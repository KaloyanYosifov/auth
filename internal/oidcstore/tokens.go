package oidcstore

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/metrics"
)

const accessTokenTTL = 10 * time.Minute

type sessionCookieKey struct{}

// WithSessionCookie returns a context that carries the value of the
// auth_session cookie, "<session uuid>.<secret>", for
// TerminateSessionFromRequest.
func WithSessionCookie(ctx context.Context, value string) context.Context {
	return context.WithValue(ctx, sessionCookieKey{}, value)
}

// refreshRequest is the token request of a refresh token.
type refreshRequest struct {
	userID   string
	clientID string
	scopes   []string
	audience []string
	authTime time.Time
	amr      []string
}

var _ op.RefreshTokenRequest = (*refreshRequest)(nil)

func (r *refreshRequest) GetAMR() []string                 { return r.amr }
func (r *refreshRequest) GetAudience() []string            { return r.audience }
func (r *refreshRequest) GetAuthTime() time.Time           { return r.authTime }
func (r *refreshRequest) GetClientID() string              { return r.clientID }
func (r *refreshRequest) GetScopes() []string              { return r.scopes }
func (r *refreshRequest) GetSubject() string               { return r.userID }
func (r *refreshRequest) SetCurrentScopes(scopes []string) { r.scopes = scopes }

// CreateAccessToken returns the ID and the expiry of a new JWT access token.
// Access tokens are not stored.
func (s *Store) CreateAccessToken(ctx context.Context, req op.TokenRequest) (_ string, _ time.Time, err error) {
	defer func() { countGrant("authorization_code", err) }()
	if ar, ok := req.(*authRequest); ok {
		if err := s.consumeAuthRequest(ctx, ar.id); err != nil {
			return "", time.Time{}, err
		}
	}
	return uuid.NewString(), s.now().Add(accessTokenTTL), nil
}

// consumeAuthRequest deletes the auth request before op creates its tokens.
// Of two token requests with the same code, only one deletes the row. A user
// that was disabled after the login gets no tokens.
func (s *Store) consumeAuthRequest(ctx context.Context, id string) error {
	var userID string
	err := s.pool.QueryRow(ctx, `DELETE FROM auth_requests WHERE id::text = $1 RETURNING user_id::text`, id).
		Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.ErrInvalidGrant().WithDescription("invalid code")
	}
	if err != nil {
		return fmt.Errorf("delete auth request: %w", err)
	}
	var disabled bool
	err = s.pool.QueryRow(ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE id::text = $1`, userID).
		Scan(&disabled)
	if err != nil {
		return fmt.Errorf("select user: %w", err)
	}
	if disabled {
		return oidc.ErrInvalidGrant().WithDescription("user is disabled")
	}
	return nil
}

// CreateAccessAndRefreshTokens starts a refresh token family for a new login,
// or rotates currentRefreshToken.
func (s *Store) CreateAccessAndRefreshTokens(ctx context.Context, req op.TokenRequest, currentRefreshToken string) (_, _ string, _ time.Time, err error) {
	grant := "authorization_code"
	if currentRefreshToken != "" {
		grant = "refresh_token"
	}
	defer func() { countGrant(grant, err) }()

	var rt auth.RefreshToken
	if currentRefreshToken != "" {
		rt, err = s.refresh.Rotate(ctx, currentRefreshToken)
		if errors.Is(err, auth.ErrTokenReused) {
			s.tokenReused(ctx, rt)
		}
	} else {
		ar, ok := req.(*authRequest)
		if !ok {
			return "", "", time.Time{}, fmt.Errorf("unsupported token request %T", req)
		}
		if err := s.consumeAuthRequest(ctx, ar.id); err != nil {
			return "", "", time.Time{}, err
		}
		rt, err = s.refresh.Create(ctx, ar.userID, ar.clientID, ar.authSessionID, ar.scopes, ar.audience, ar.authTime)
	}
	if err != nil {
		return "", "", time.Time{}, refreshError(err)
	}
	return uuid.NewString(), rt.Token, s.now().Add(accessTokenTTL), nil
}

// refreshError maps the refresh store errors to invalid_grant.
func refreshError(err error) error {
	if errors.Is(err, auth.ErrTokenReused) || errors.Is(err, auth.ErrTokenRevoked) ||
		errors.Is(err, auth.ErrTokenExpired) || errors.Is(err, auth.ErrTokenInvalid) ||
		errors.Is(err, auth.ErrUserDisabled) {
		return oidc.ErrInvalidGrant().WithParent(err)
	}
	return err
}

// countGrant counts a token request by its grant and the error of its result.
func countGrant(grant string, err error) {
	result := "ok"
	var oidcErr *oidc.Error
	switch {
	case errors.As(err, &oidcErr) && oidcErr.ErrorType == oidc.InvalidGrant:
		result = "invalid_grant"
	case err != nil:
		result = "error"
	}
	metrics.TokenGrants.Inc(grant, result)
}

// TokenRequestByRefreshToken finds the token without a rotation. A token
// that was already rotated goes to Rotate, which revokes its auth session.
func (s *Store) TokenRequestByRefreshToken(ctx context.Context, token string) (_ op.RefreshTokenRequest, err error) {
	// On an error, op does not call CreateAccessAndRefreshTokens, so the
	// refused refresh grant is counted here.
	defer func() {
		if err != nil {
			countGrant("refresh_token", err)
		}
	}()
	var (
		r         refreshRequest
		expiresAt time.Time
		revokedAt *time.Time
		replaced  bool
	)
	err = s.pool.QueryRow(ctx,
		`SELECT user_id::text, client_id, scopes, audience, auth_time, expires_at, revoked_at,
		        replaced_by IS NOT NULL
		 FROM refresh_tokens WHERE token_hash = $1`, sha256Bytes(token)).
		Scan(&r.userID, &r.clientID, &r.scopes, &r.audience, &r.authTime, &expiresAt, &revokedAt, &replaced)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, refreshError(auth.ErrTokenInvalid)
	}
	if err != nil {
		return nil, fmt.Errorf("select refresh token: %w", err)
	}
	if revokedAt != nil {
		if replaced {
			if rt, err := s.refresh.Rotate(ctx, token); err != nil {
				if errors.Is(err, auth.ErrTokenReused) {
					s.tokenReused(ctx, rt)
				}
				return nil, refreshError(err)
			}
		}
		return nil, refreshError(auth.ErrTokenRevoked)
	}
	if !s.now().Before(expiresAt) {
		return nil, refreshError(auth.ErrTokenExpired)
	}
	r.amr = s.amr()
	return &r, nil
}

// TerminateSessionFromRequest revokes the auth-host session of the
// auth_session cookie in the context and all its refresh tokens. With an
// id_token_hint, the session user must be the subject of the hint. It returns
// the post-logout redirect URI.
func (s *Store) TerminateSessionFromRequest(ctx context.Context, req *op.EndSessionRequest) (string, error) {
	cookie, _ := ctx.Value(sessionCookieKey{}).(string)
	sessionID, userID, err := s.sessionFromCookie(ctx, cookie)
	if err != nil {
		return "", err
	}
	if sessionID != "" && (req.UserID == "" || req.UserID == userID) {
		if err := s.refresh.RevokeAuthSession(ctx, sessionID); err != nil {
			return "", err
		}
	}
	return req.RedirectURI, nil
}

// sessionFromCookie returns the auth session and its user, or empty strings
// when the cookie does not match a session. The row holds the SHA-256 of the
// secret part of the cookie.
func (s *Store) sessionFromCookie(ctx context.Context, cookie string) (sessionID, userID string, err error) {
	id, secret, ok := strings.Cut(cookie, ".")
	if !ok || id == "" || secret == "" {
		return "", "", nil
	}
	var hash []byte
	err = s.pool.QueryRow(ctx, `SELECT user_id::text, secret_hash FROM auth_sessions WHERE id::text = $1`, id).
		Scan(&userID, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("select auth session: %w", err)
	}
	if subtle.ConstantTimeCompare(hash, sha256Bytes(secret)) != 1 {
		return "", "", nil
	}
	return id, userID, nil
}

// TerminateSession revokes all refresh tokens of the user for the client.
func (s *Store) TerminateSession(ctx context.Context, userID, clientID string) error {
	return s.revoke(ctx, userID,
		`UPDATE refresh_tokens SET revoked_at = $3
		 WHERE user_id::text = $1 AND client_id = $2 AND revoked_at IS NULL`,
		userID, clientID, s.now())
}

// RevokeToken revokes the token family of a refresh token of the client.
// tokenOrTokenID is the token ID when userID is set, else the plain refresh
// token. An unknown token, such as an access token ID, is not an error.
func (s *Store) RevokeToken(ctx context.Context, tokenOrTokenID, userID, clientID string) *oidc.Error {
	query := `SELECT user_id::text, client_id, family_id::text FROM refresh_tokens WHERE id::text = $1`
	var arg any = tokenOrTokenID
	if userID == "" {
		query = `SELECT user_id::text, client_id, family_id::text FROM refresh_tokens WHERE token_hash = $1`
		arg = sha256Bytes(tokenOrTokenID)
	}
	var owner, tokenClient, familyID string
	err := s.pool.QueryRow(ctx, query, arg).Scan(&owner, &tokenClient, &familyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	if tokenClient != clientID {
		return oidc.ErrInvalidClient().WithDescription("token was not issued for this client")
	}
	err = s.revoke(ctx, owner,
		`UPDATE refresh_tokens SET revoked_at = $2 WHERE family_id::text = $1 AND revoked_at IS NULL`,
		familyID, s.now())
	if err != nil {
		return oidc.ErrServerError().WithParent(err)
	}
	return nil
}

// revoke locks the user row and runs update. The lock makes the update wait
// for a running rotation, as in auth.RefreshStore.
func (s *Store) revoke(ctx context.Context, userID, update string, args ...any) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id::text = $1 FOR UPDATE`, userID); err != nil {
		return fmt.Errorf("lock user: %w", err)
	}
	if _, err := tx.Exec(ctx, update, args...); err != nil {
		return fmt.Errorf("revoke refresh tokens: %w", err)
	}
	return tx.Commit(ctx)
}

// GetRefreshTokenInfo returns the user ID and the token ID of a refresh token.
func (s *Store) GetRefreshTokenInfo(ctx context.Context, _ string, token string) (userID, tokenID string, err error) {
	err = s.pool.QueryRow(ctx, `SELECT user_id::text, id::text FROM refresh_tokens WHERE token_hash = $1`,
		sha256Bytes(token)).Scan(&userID, &tokenID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", op.ErrInvalidRefreshToken
	}
	if err != nil {
		return "", "", fmt.Errorf("select refresh token: %w", err)
	}
	return userID, tokenID, nil
}
