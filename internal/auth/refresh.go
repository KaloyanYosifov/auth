package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RefreshTokenTTL is the lifetime of a refresh token after its last use.
const RefreshTokenTTL = 90 * 24 * time.Hour

var (
	ErrTokenInvalid = errors.New("refresh token is not valid")
	ErrTokenExpired = errors.New("refresh token expired")
	ErrTokenReused  = errors.New("refresh token was used again after rotation")
	ErrTokenRevoked = errors.New("session was revoked")
	ErrUserDisabled = errors.New("user is disabled")
)

// RefreshToken is a new plain refresh token. SessionID is the token family:
// it stays the same over all rotations of one client login. AuthSessionID is
// the login on the auth host that the client login came from.
type RefreshToken struct {
	Token         string
	UserID        string
	SessionID     string
	ClientID      string
	AuthSessionID string
	Scopes        []string
	Audience      []string
	AuthTime      time.Time
}

// RefreshStore keeps refresh tokens in the refresh_tokens table. It stores
// only the SHA-256 of each token.
type RefreshStore struct {
	pool *pgxpool.Pool
	Now  func() time.Time
}

func NewRefreshStore(pool *pgxpool.Pool) *RefreshStore {
	return &RefreshStore{pool: pool, Now: time.Now}
}

// Create starts a new token family for a client login of the user and
// returns its first token.
func (s *RefreshStore) Create(ctx context.Context, userID, clientID, authSessionID string, scopes, audience []string, authTime time.Time) (RefreshToken, error) {
	token, hash, err := newRefreshToken()
	if err != nil {
		return RefreshToken{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RefreshToken{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The key share lock waits for the lock of a disable, so no token is
	// created after the disable commits.
	var disabledAt *time.Time
	err = tx.QueryRow(ctx, `SELECT disabled_at FROM users WHERE id = $1 FOR KEY SHARE`, userID).Scan(&disabledAt)
	if err != nil {
		return RefreshToken{}, fmt.Errorf("lock user: %w", err)
	}
	if disabledAt != nil {
		return RefreshToken{}, ErrUserDisabled
	}

	now := s.Now()
	var familyID string
	err = tx.QueryRow(ctx,
		`INSERT INTO refresh_tokens
		   (id, user_id, family_id, token_hash, client_id, auth_session_id, scopes, audience, auth_time,
		    created_at, last_used_at, expires_at)
		 VALUES (gen_random_uuid(), $1, gen_random_uuid(), $2, $3, $4, $5, $6, $7, $8, $8, $9)
		 RETURNING family_id::text`,
		userID, hash, clientID, authSessionID, scopes, audience, authTime, now, now.Add(RefreshTokenTTL)).
		Scan(&familyID)
	if err != nil {
		return RefreshToken{}, fmt.Errorf("insert refresh token: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RefreshToken{}, err
	}
	return RefreshToken{
		Token:         token,
		UserID:        userID,
		SessionID:     familyID,
		ClientID:      clientID,
		AuthSessionID: authSessionID,
		Scopes:        scopes,
		Audience:      audience,
		AuthTime:      authTime,
	}, nil
}

// Rotate replaces the token with a new token of the same family. If the
// token was already rotated, Rotate revokes the auth session of the token
// with all its refresh tokens and returns ErrTokenReused with the user,
// client and auth session of the token, but no new token. A token that a
// logout, an admin or a reuse ended gives ErrTokenRevoked.
func (s *RefreshStore) Rotate(ctx context.Context, token string) (RefreshToken, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RefreshToken{}, err
	}
	defer tx.Rollback(ctx)

	// Lock the user row before the token row, in the same order as the
	// revoke functions, so that a revoke waits for this rotation and then
	// also ends the new token.
	var owner string
	err = tx.QueryRow(ctx, `SELECT user_id::text FROM refresh_tokens WHERE token_hash = $1`,
		hashRefreshToken(token)).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefreshToken{}, ErrTokenInvalid
	}
	if err != nil {
		return RefreshToken{}, fmt.Errorf("select refresh token: %w", err)
	}
	var disabledAt *time.Time
	err = tx.QueryRow(ctx, `SELECT disabled_at FROM users WHERE id = $1 FOR KEY SHARE`, owner).Scan(&disabledAt)
	if err != nil {
		return RefreshToken{}, fmt.Errorf("lock user: %w", err)
	}
	if disabledAt != nil {
		return RefreshToken{}, ErrUserDisabled
	}

	now := s.Now()
	var (
		id                   string
		rt                   RefreshToken
		createdAt, expiresAt time.Time
		revokedAt            *time.Time
		replacedBy           *string
	)
	err = tx.QueryRow(ctx,
		`SELECT id::text, user_id::text, family_id::text, client_id, auth_session_id::text,
		        scopes, audience, auth_time, created_at, expires_at, revoked_at, replaced_by::text
		 FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE`,
		hashRefreshToken(token)).
		Scan(&id, &rt.UserID, &rt.SessionID, &rt.ClientID, &rt.AuthSessionID,
			&rt.Scopes, &rt.Audience, &rt.AuthTime, &createdAt, &expiresAt, &revokedAt, &replacedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefreshToken{}, ErrTokenInvalid
	}
	if err != nil {
		return RefreshToken{}, fmt.Errorf("select refresh token: %w", err)
	}

	if revokedAt != nil {
		if replacedBy == nil {
			return RefreshToken{}, ErrTokenRevoked
		}
		if _, err := tx.Exec(ctx, revokeAuthSessionSQL, rt.AuthSessionID, now); err != nil {
			return RefreshToken{}, fmt.Errorf("revoke auth session: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return RefreshToken{}, err
		}
		// rt has no Token: the owner is only for the log of the reuse.
		return rt, ErrTokenReused
	}
	if !now.Before(expiresAt) {
		return RefreshToken{}, ErrTokenExpired
	}

	next, nextHash, err := newRefreshToken()
	if err != nil {
		return RefreshToken{}, err
	}
	var nextID string
	err = tx.QueryRow(ctx,
		`INSERT INTO refresh_tokens
		   (id, user_id, family_id, token_hash, client_id, auth_session_id, scopes, audience, auth_time,
		    created_at, last_used_at, expires_at)
		 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		 RETURNING id::text`,
		rt.UserID, rt.SessionID, nextHash, rt.ClientID, rt.AuthSessionID, rt.Scopes, rt.Audience, rt.AuthTime,
		createdAt, now, now.Add(RefreshTokenTTL)).Scan(&nextID)
	if err != nil {
		return RefreshToken{}, fmt.Errorf("insert rotated token: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`UPDATE refresh_tokens SET revoked_at = $2, replaced_by = $3, last_used_at = $2
		 WHERE id = $1`, id, now, nextID); err != nil {
		return RefreshToken{}, fmt.Errorf("revoke old token: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RefreshToken{}, err
	}
	rt.Token = next
	return rt, nil
}

// revokeAuthSessionSQL sets revoked_at on the auth session $1 and on all its
// refresh tokens.
const revokeAuthSessionSQL = `
	WITH revoked_session AS (
		UPDATE auth_sessions SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1
	)
	UPDATE refresh_tokens SET revoked_at = $2
	WHERE auth_session_id = $1 AND revoked_at IS NULL`

// Revoke ends the token family of the token (logout). An unknown or already
// revoked token is not an error.
func (s *RefreshStore) Revoke(ctx context.Context, token string) error {
	_, err := s.revoke(ctx,
		`SELECT user_id::text FROM refresh_tokens WHERE token_hash = $1`, []any{hashRefreshToken(token)},
		`UPDATE refresh_tokens SET revoked_at = $2
		 WHERE family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)
		   AND revoked_at IS NULL`,
		hashRefreshToken(token), s.Now())
	if err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	return nil
}

// RevokeAuthSession ends the auth session and all its refresh tokens. An
// unknown auth session is not an error.
func (s *RefreshStore) RevokeAuthSession(ctx context.Context, authSessionID string) error {
	_, err := s.revoke(ctx,
		`SELECT user_id::text FROM auth_sessions WHERE id::text = $1`, []any{authSessionID},
		revokeAuthSessionSQL, authSessionID, s.Now())
	if err != nil {
		return fmt.Errorf("revoke auth session: %w", err)
	}
	return nil
}

// RevokeAllForUser ends all refresh tokens of the user.
func (s *RefreshStore) RevokeAllForUser(ctx context.Context, userID string) error {
	_, err := s.revoke(ctx,
		`SELECT id::text FROM users WHERE id::text = $1`, []any{userID},
		`UPDATE refresh_tokens SET revoked_at = $2
		 WHERE user_id::text = $1 AND revoked_at IS NULL`, userID, s.Now())
	if err != nil {
		return fmt.Errorf("revoke all sessions: %w", err)
	}
	return nil
}

// RevokeOtherAuthSessions ends all auth sessions of the user except keepID,
// and all refresh tokens of these sessions. It returns the number of ended
// sessions.
func (s *RefreshStore) RevokeOtherAuthSessions(ctx context.Context, userID, keepID string) (int64, error) {
	n, err := s.revoke(ctx,
		`SELECT id::text FROM users WHERE id::text = $1`, []any{userID},
		`WITH revoked_tokens AS (
			UPDATE refresh_tokens SET revoked_at = $3
			WHERE user_id::text = $1 AND auth_session_id::text <> $2 AND revoked_at IS NULL
		)
		UPDATE auth_sessions SET revoked_at = $3
		WHERE user_id::text = $1 AND id::text <> $2 AND revoked_at IS NULL`,
		userID, keepID, s.Now())
	if err != nil {
		return 0, fmt.Errorf("revoke other auth sessions: %w", err)
	}
	return n, nil
}

// revoke finds the user with userSQL, locks the user row and then runs
// update. It returns the number of rows that update changed. Rotate holds a key share
// lock on the user row while it replaces a token. The lock makes update wait
// for a running rotation, and update then sees the new token too. A user
// that userSQL does not find is not an error.
func (s *RefreshStore) revoke(ctx context.Context, userSQL string, userArgs []any, update string, args ...any) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var userID string
	err = tx.QueryRow(ctx, userSQL, userArgs...).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("find user: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		return 0, fmt.Errorf("lock user: %w", err)
	}
	tag, err := tx.Exec(ctx, update, args...)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}

func newRefreshToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, hashRefreshToken(token), nil
}

func hashRefreshToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
