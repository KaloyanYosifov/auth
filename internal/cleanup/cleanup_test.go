package cleanup_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/internal/cleanup"
	"github.com/KaloyanYosifov/auth/internal/metrics"
	"github.com/KaloyanYosifov/auth/pgtest"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
}

func run(t *testing.T, pool *pgxpool.Pool) cleanup.Counts {
	t.Helper()
	counts, err := cleanup.Run(context.Background(), pool, now)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return counts
}

func exists(t *testing.T, pool *pgxpool.Pool, table, where string, args ...any) bool {
	t.Helper()
	var ok bool
	err := pool.QueryRow(context.Background(),
		`SELECT EXISTS (SELECT 1 FROM `+table+` WHERE `+where+`)`, args...).Scan(&ok)
	if err != nil {
		t.Fatalf("query %s: %v", table, err)
	}
	return ok
}

func insertUser(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO users (id, email, password_hash, role)
		 VALUES (gen_random_uuid(), gen_random_uuid()::text || '@example.com', 'x', 'user')
		 RETURNING id::text`).Scan(&id)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return id
}

func insertSession(t *testing.T, pool *pgxpool.Pool, userID string, expiresAt time.Time, revokedAt *time.Time) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO auth_sessions (id, user_id, secret_hash, expires_at, revoked_at)
		 VALUES (gen_random_uuid(), $1, gen_random_uuid()::text::bytea, $2, $3)
		 RETURNING id::text`, userID, expiresAt, revokedAt).Scan(&id)
	if err != nil {
		t.Fatalf("insert auth session: %v", err)
	}
	return id
}

type token struct {
	family     string
	expiresAt  time.Time
	revokedAt  *time.Time
	replacedBy *string
}

func insertToken(t *testing.T, pool *pgxpool.Pool, userID, sessionID string, tok token) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, client_id, auth_session_id,
		     scopes, audience, auth_time, expires_at, revoked_at, replaced_by)
		 VALUES (gen_random_uuid(), $1, $2, gen_random_uuid()::text::bytea, 'mt', $3,
		     '{openid}', '{mt-api}', $4, $5, $6, $7)
		 RETURNING id::text`,
		userID, tok.family, sessionID, now, tok.expiresAt, tok.revokedAt, tok.replacedBy).Scan(&id)
	if err != nil {
		t.Fatalf("insert refresh token: %v", err)
	}
	return id
}

func newFamily(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		t.Fatalf("new family: %v", err)
	}
	return id
}

func insertAuthRequest(t *testing.T, pool *pgxpool.Pool, expiresAt time.Time) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO auth_requests (id, client_id, redirect_uri, scopes, response_type, expires_at)
		 VALUES (gen_random_uuid(), 'mt', 'https://mt.example.com/cb', '{openid}', 'code', $1)
		 RETURNING id::text`, expiresAt).Scan(&id)
	if err != nil {
		t.Fatalf("insert auth request: %v", err)
	}
	return id
}

func insertInvite(t *testing.T, pool *pgxpool.Pool, expiresAt time.Time, usedAt *time.Time) string {
	t.Helper()
	var email string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO invites (token_hash, email, role, expires_at, used_at)
		 VALUES (gen_random_uuid()::text::bytea, gen_random_uuid()::text || '@example.com', 'user', $1, $2)
		 RETURNING email::text`, expiresAt, usedAt).Scan(&email)
	if err != nil {
		t.Fatalf("insert invite: %v", err)
	}
	return email
}

func ptr[T any](v T) *T { return &v }

func TestDeletesOldAuthRequests(t *testing.T) {
	pool := newPool(t)
	old := insertAuthRequest(t, pool, now.Add(-2*time.Hour))
	recent := insertAuthRequest(t, pool, now.Add(-30*time.Minute))

	run(t, pool)

	if exists(t, pool, "auth_requests", "id = $1", old) {
		t.Error("auth request that expired 2 hours ago is still there")
	}
	if !exists(t, pool, "auth_requests", "id = $1", recent) {
		t.Error("auth request that expired 30 minutes ago is gone")
	}
}

func TestDeletesOldInvites(t *testing.T) {
	pool := newPool(t)
	expired := insertInvite(t, pool, now.Add(-8*day), nil)
	used := insertInvite(t, pool, now.Add(1*day), ptr(now.Add(-8*day)))
	recent := insertInvite(t, pool, now.Add(-1*day), nil)

	run(t, pool)

	if exists(t, pool, "invites", "email = $1", expired) {
		t.Error("invite that expired 8 days ago is still there")
	}
	if exists(t, pool, "invites", "email = $1", used) {
		t.Error("invite used 8 days ago is still there")
	}
	if !exists(t, pool, "invites", "email = $1", recent) {
		t.Error("invite that expired 1 day ago is gone")
	}
}

func TestKeepsSessionWithLiveRefreshToken(t *testing.T) {
	pool := newPool(t)
	user := insertUser(t, pool)
	session := insertSession(t, pool, user, now.Add(-40*day), nil)
	tok := insertToken(t, pool, user, session, token{family: newFamily(t, pool), expiresAt: now.Add(50 * day)})

	run(t, pool)

	if !exists(t, pool, "auth_sessions", "id = $1", session) {
		t.Error("auth session with a live refresh token is gone")
	}
	if !exists(t, pool, "refresh_tokens", "id = $1", tok) {
		t.Error("live refresh token is gone")
	}
}

func TestKeepsRotatedRowsOfLiveFamily(t *testing.T) {
	pool := newPool(t)
	user := insertUser(t, pool)
	session := insertSession(t, pool, user, now.Add(10*day), nil)
	family := newFamily(t, pool)
	current := insertToken(t, pool, user, session, token{family: family, expiresAt: now.Add(30 * day)})
	rotated := insertToken(t, pool, user, session, token{
		family:     family,
		expiresAt:  now.Add(-5 * day),
		revokedAt:  ptr(now.Add(-5 * day)),
		replacedBy: &current,
	})

	run(t, pool)

	if !exists(t, pool, "refresh_tokens", "id = $1", rotated) {
		t.Error("rotated row of a live family is gone")
	}
	if !exists(t, pool, "refresh_tokens", "id = $1", current) {
		t.Error("current row of a live family is gone")
	}
}

func TestDeletesDeadFamily(t *testing.T) {
	pool := newPool(t)
	user := insertUser(t, pool)
	session := insertSession(t, pool, user, now.Add(10*day), nil)

	expired := newFamily(t, pool)
	insertToken(t, pool, user, session, token{family: expired, expiresAt: now.Add(-3 * day), revokedAt: ptr(now.Add(-3 * day))})
	insertToken(t, pool, user, session, token{family: expired, expiresAt: now.Add(-2 * day)})

	revoked := newFamily(t, pool)
	insertToken(t, pool, user, session, token{family: revoked, expiresAt: now.Add(20 * day), revokedAt: ptr(now.Add(-3 * day))})
	insertToken(t, pool, user, session, token{family: revoked, expiresAt: now.Add(25 * day), revokedAt: ptr(now.Add(-2 * day))})

	// Revoked only 1 hour ago, so Rotate can still see a reuse.
	recent := newFamily(t, pool)
	insertToken(t, pool, user, session, token{family: recent, expiresAt: now.Add(20 * day), revokedAt: ptr(now.Add(-time.Hour))})

	run(t, pool)

	if exists(t, pool, "refresh_tokens", "family_id = $1", expired) {
		t.Error("expired family is still there")
	}
	if exists(t, pool, "refresh_tokens", "family_id = $1", revoked) {
		t.Error("revoked family is still there")
	}
	if !exists(t, pool, "refresh_tokens", "family_id = $1", recent) {
		t.Error("recently revoked family is gone")
	}
}

func TestDeletesDeadSession(t *testing.T) {
	pool := newPool(t)
	user := insertUser(t, pool)
	expired := insertSession(t, pool, user, now.Add(-1*day), nil)
	insertToken(t, pool, user, expired, token{family: newFamily(t, pool), expiresAt: now.Add(-2 * day)})
	revoked := insertSession(t, pool, user, now.Add(10*day), ptr(now.Add(-time.Hour)))
	live := insertSession(t, pool, user, now.Add(10*day), nil)

	run(t, pool)

	if exists(t, pool, "auth_sessions", "id = $1", expired) {
		t.Error("expired auth session is still there")
	}
	if exists(t, pool, "auth_sessions", "id = $1", revoked) {
		t.Error("revoked auth session is still there")
	}
	if !exists(t, pool, "auth_sessions", "id = $1", live) {
		t.Error("live auth session is gone")
	}
}

func TestRunCounts(t *testing.T) {
	pool := newPool(t)
	insertAuthRequest(t, pool, now.Add(-2*time.Hour))
	insertInvite(t, pool, now.Add(-8*day), nil)
	insertInvite(t, pool, now.Add(-9*day), nil)
	user := insertUser(t, pool)
	session := insertSession(t, pool, user, now.Add(-1*day), nil)
	family := newFamily(t, pool)
	insertToken(t, pool, user, session, token{family: family, expiresAt: now.Add(-3 * day)})
	insertToken(t, pool, user, session, token{family: family, expiresAt: now.Add(-2 * day)})
	insertToken(t, pool, user, session, token{family: newFamily(t, pool), expiresAt: now.Add(-2 * day)})

	tables := []string{"auth_requests", "invites", "refresh_tokens", "auth_sessions"}
	before := map[string]uint64{}
	for _, table := range tables {
		before[table] = metrics.CleanupDeleted.Value(table)
	}

	got := run(t, pool)

	want := cleanup.Counts{AuthRequests: 1, Invites: 2, RefreshTokens: 3, AuthSessions: 1}
	if got != want {
		t.Errorf("Run = %+v, want %+v", got, want)
	}
	for table, n := range map[string]int64{
		"auth_requests":  want.AuthRequests,
		"invites":        want.Invites,
		"refresh_tokens": want.RefreshTokens,
		"auth_sessions":  want.AuthSessions,
	} {
		if d := metrics.CleanupDeleted.Value(table) - before[table]; d != uint64(n) {
			t.Errorf("CleanupDeleted{table=%q} grew by %d, want %d", table, d, n)
		}
	}
}

func TestLoopStopsOnCancel(t *testing.T) {
	pool := newPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		cleanup.Loop(ctx, pool, slog.New(slog.DiscardHandler), 10*time.Millisecond)
		close(done)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Loop did not return after cancel")
	}
}
