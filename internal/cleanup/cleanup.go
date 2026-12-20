// Package cleanup deletes old rows of the auth database.
package cleanup

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/internal/metrics"
)

// Counts are the rows that one Run deleted, by table.
type Counts struct {
	AuthRequests  int64
	Invites       int64
	RefreshTokens int64
	AuthSessions  int64
}

// A family stays until all its rows are dead, because Rotate needs the
// rotated rows to see a token reuse.
const deleteDeadFamilies = `
DELETE FROM refresh_tokens WHERE family_id IN (
    SELECT family_id FROM refresh_tokens
    GROUP BY family_id
    HAVING max(expires_at) < $1
        OR (bool_and(revoked_at IS NOT NULL) AND max(revoked_at) < $1))`

// A session with a refresh token stays, because the delete cascades to the
// token and logs the user out of the apps.
const deleteDeadSessions = `
DELETE FROM auth_sessions s
WHERE (s.expires_at < $1 OR s.revoked_at IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.auth_session_id = s.id)`

// Run deletes the old rows once.
func Run(ctx context.Context, pool *pgxpool.Pool, now time.Time) (Counts, error) {
	var c Counts
	// Sessions go after their token families, because of the cascade.
	steps := []struct {
		table string
		n     *int64
		sql   string
		args  []any
	}{
		{"auth_requests", &c.AuthRequests,
			`DELETE FROM auth_requests WHERE expires_at < $1`,
			[]any{now.Add(-time.Hour)}},
		{"invites", &c.Invites,
			`DELETE FROM invites WHERE expires_at < $1 OR used_at < $1`,
			[]any{now.Add(-7 * 24 * time.Hour)}},
		{"refresh_tokens", &c.RefreshTokens, deleteDeadFamilies,
			[]any{now.Add(-24 * time.Hour)}},
		{"auth_sessions", &c.AuthSessions, deleteDeadSessions,
			[]any{now}},
	}
	for _, s := range steps {
		tag, err := pool.Exec(ctx, s.sql, s.args...)
		if err != nil {
			return c, err
		}
		*s.n = tag.RowsAffected()
		metrics.CleanupDeleted.Add(uint64(*s.n), s.table) // #nosec G115 -- RowsAffected is never negative
	}
	return c, nil
}

// Loop waits 1 minute, then calls Run every interval until ctx ends.
func Loop(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, interval time.Duration) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		runOnce(ctx, pool, logger)
		timer.Reset(interval)
	}
}

func runOnce(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	now := time.Now()
	c, err := Run(ctx, pool, now)
	if err != nil {
		metrics.CleanupRuns.Inc("error")
		logger.Error("cleanup failed", "error", err)
		return
	}
	metrics.CleanupRuns.Inc("ok")
	metrics.CleanupLastSuccess.Set(float64(now.Unix()))
	logger.Debug("cleanup done",
		"auth_requests", c.AuthRequests,
		"invites", c.Invites,
		"refresh_tokens", c.RefreshTokens,
		"auth_sessions", c.AuthSessions)
}
