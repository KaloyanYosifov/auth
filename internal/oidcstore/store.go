// Package oidcstore connects the op package of zitadel/oidc to the auth-server
// database, the client file and the signing keys.
package oidcstore

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/clients"
	"github.com/KaloyanYosifov/auth/internal/keys"
	"github.com/KaloyanYosifov/auth/internal/metrics"
)

// Store implements op.Storage.
type Store struct {
	pool    *pgxpool.Pool
	clients *clients.Registry
	keys    *keys.Set
	refresh *auth.RefreshStore
	now     func() time.Time

	// TOTPDisabled makes GetAMR return only "pwd".
	TOTPDisabled bool
	// Logger gets the security events. Nil means slog.Default.
	Logger *slog.Logger
}

var (
	_ op.Storage                        = (*Store)(nil)
	_ op.CanTerminateSessionFromRequest = (*Store)(nil)
)

func New(pool *pgxpool.Pool, clients *clients.Registry, keys *keys.Set, now func() time.Time) *Store {
	refresh := auth.NewRefreshStore(pool)
	refresh.Now = now
	return &Store{pool: pool, clients: clients, keys: keys, refresh: refresh, now: now}
}

// Health pings the database.
func (s *Store) Health(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// tokenReused counts and logs a refresh token reuse. Rotate has already
// revoked the auth session of the token.
func (s *Store) tokenReused(ctx context.Context, rt auth.RefreshToken) {
	metrics.RefreshReuse.Inc()
	logger := s.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.WarnContext(ctx, "refresh token reused, auth session revoked",
		"user_id", rt.UserID, "client_id", rt.ClientID, "auth_session_id", rt.AuthSessionID)
}

func (s *Store) amr() []string {
	if s.TOTPDisabled {
		return []string{"pwd"}
	}
	return []string{"pwd", "otp"}
}

func sha256Bytes(v string) []byte {
	sum := sha256.Sum256([]byte(v))
	return sum[:]
}
