package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	sessionCookieName = "auth_session"
	// sessionTTL is the lifetime of an auth-host session after its last use.
	sessionTTL = 30 * 24 * time.Hour
)

// session is a valid auth-host session.
type session struct {
	id     string
	userID string
	// createdAt is the time of the last login, the auth_time of the session.
	createdAt time.Time
	// cookie is the cookie value, "<session uuid>.<secret>".
	cookie string
}

// currentSession returns the session of the auth_session cookie, or nil when
// there is no cookie or the session is unknown, revoked or expired.
func (h *Handler) currentSession(ctx context.Context, r *http.Request) (*session, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, nil
	}
	id, secret, ok := strings.Cut(c.Value, ".")
	if !ok || secret == "" || uuid.Validate(id) != nil {
		return nil, nil
	}
	var (
		s         = session{cookie: c.Value}
		hash      []byte
		expiresAt time.Time
		revokedAt *time.Time
	)
	err = h.pool.QueryRow(ctx,
		`SELECT id::text, user_id::text, secret_hash, created_at, expires_at, revoked_at
		 FROM auth_sessions WHERE id = $1`, id).
		Scan(&s.id, &s.userID, &hash, &s.createdAt, &expiresAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("select auth session: %w", err)
	}
	if subtle.ConstantTimeCompare(hash, hashSecret(secret)) != 1 {
		return nil, nil
	}
	if revokedAt != nil || !expiresAt.After(h.now()) {
		return nil, nil
	}
	return &s, nil
}

// createSession inserts a new session for the user in tx.
func (h *Handler) createSession(ctx context.Context, tx pgx.Tx, userID string) (*session, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	now := h.now()
	s := &session{id: uuid.NewString(), userID: userID, createdAt: now}
	s.cookie = s.id + "." + secret
	_, err := tx.Exec(ctx,
		`INSERT INTO auth_sessions (id, user_id, secret_hash, created_at, last_seen_at, expires_at)
		 VALUES ($1, $2, $3, $4, $4, $5)`,
		s.id, userID, hashSecret(secret), now, now.Add(sessionTTL))
	if err != nil {
		return nil, fmt.Errorf("insert auth session: %w", err)
	}
	return s, nil
}

// touchSession moves the expiry of the session to sessionTTL after now. After
// a new login, it also sets created_at to now.
func (h *Handler) touchSession(ctx context.Context, tx pgx.Tx, s *session, loggedIn bool) error {
	now := h.now()
	if loggedIn {
		s.createdAt = now
	}
	_, err := tx.Exec(ctx,
		`UPDATE auth_sessions SET created_at = $2, last_seen_at = $3, expires_at = $4 WHERE id = $1`,
		s.id, s.createdAt, now, now.Add(sessionTTL))
	if err != nil {
		return fmt.Errorf("update auth session: %w", err)
	}
	return nil
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, value string) {
	// Secure comes from COOKIE_SECURE. It is false only for local HTTP development.
	http.SetCookie(w, &http.Cookie{ // #nosec G124
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func hashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}
