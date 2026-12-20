package oidcstore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const authRequestTTL = 10 * time.Minute

// authRequest is one row of auth_requests.
type authRequest struct {
	id                  string
	clientID            string
	redirectURI         string
	state               string
	nonce               string
	scopes              []string
	responseType        string
	responseMode        string
	codeChallenge       string
	codeChallengeMethod string
	userID              string
	authSessionID       string
	authTime            time.Time
	done                bool
	audience            []string
	amr                 []string
}

var _ op.AuthRequest = (*authRequest)(nil)

func (r *authRequest) GetID() string                      { return r.id }
func (r *authRequest) GetACR() string                     { return "" }
func (r *authRequest) GetAMR() []string                   { return r.amr }
func (r *authRequest) GetAudience() []string              { return r.audience }
func (r *authRequest) GetAuthTime() time.Time             { return r.authTime }
func (r *authRequest) GetClientID() string                { return r.clientID }
func (r *authRequest) GetNonce() string                   { return r.nonce }
func (r *authRequest) GetRedirectURI() string             { return r.redirectURI }
func (r *authRequest) GetResponseType() oidc.ResponseType { return oidc.ResponseType(r.responseType) }
func (r *authRequest) GetResponseMode() oidc.ResponseMode { return oidc.ResponseMode(r.responseMode) }
func (r *authRequest) GetScopes() []string                { return r.scopes }
func (r *authRequest) GetState() string                   { return r.state }
func (r *authRequest) GetSubject() string                 { return r.userID }
func (r *authRequest) Done() bool                         { return r.done }

func (r *authRequest) GetCodeChallenge() *oidc.CodeChallenge {
	if r.codeChallenge == "" {
		return nil
	}
	return &oidc.CodeChallenge{
		Challenge: r.codeChallenge,
		Method:    oidc.CodeChallengeMethod(r.codeChallengeMethod),
	}
}

// CreateAuthRequest stores the request for 10 minutes. The user is set later
// by the login pages, so the userID of op is not used.
func (s *Store) CreateAuthRequest(ctx context.Context, req *oidc.AuthRequest, _ string) (op.AuthRequest, error) {
	if _, ok := s.clients.Get(req.ClientID); !ok {
		return nil, fmt.Errorf("unknown client %q", req.ClientID)
	}
	scopes := []string(req.Scopes)
	if scopes == nil {
		scopes = []string{}
	}
	var maxAge *int64
	if req.MaxAge != nil {
		// The max_age column is an integer.
		if *req.MaxAge > math.MaxInt32 {
			return nil, oidc.ErrInvalidRequest().WithDescription("max_age is too large")
		}
		v := int64(*req.MaxAge)
		maxAge = &v
	}
	id := uuid.NewString()
	_, err := s.pool.Exec(ctx,
		`INSERT INTO auth_requests
		   (id, client_id, redirect_uri, state, nonce, scopes, response_type, response_mode,
		    code_challenge, code_challenge_method, prompt, max_age, login_hint, created_at, expires_at)
		 VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6, $7, NULLIF($8, ''),
		         NULLIF($9, ''), NULLIF($10, ''), $11, $12, NULLIF($13, ''), $14, $15)`,
		id, req.ClientID, req.RedirectURI, req.State, req.Nonce, scopes, string(req.ResponseType),
		string(req.ResponseMode), req.CodeChallenge, string(req.CodeChallengeMethod),
		[]string(req.Prompt), maxAge, req.LoginHint, s.now(), s.now().Add(authRequestTTL))
	if err != nil {
		return nil, fmt.Errorf("insert auth request: %w", err)
	}
	return s.AuthRequestByID(ctx, id)
}

const selectAuthRequest = `
	SELECT id::text, client_id, redirect_uri, COALESCE(state, ''), COALESCE(nonce, ''), scopes,
	       response_type, COALESCE(response_mode, ''), COALESCE(code_challenge, ''),
	       COALESCE(code_challenge_method, ''), COALESCE(user_id::text, ''),
	       COALESCE(auth_session_id::text, ''), auth_time, done
	FROM auth_requests`

// AuthRequestByID returns a request that has not expired.
func (s *Store) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	return s.authRequest(ctx, selectAuthRequest+` WHERE id::text = $1 AND expires_at > $2`, id, s.now())
}

// AuthRequestByCode returns the done request of the code.
func (s *Store) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	return s.authRequest(ctx, selectAuthRequest+` WHERE code_hash = $1 AND done AND expires_at > $2`,
		sha256Bytes(code), s.now())
}

func (s *Store) authRequest(ctx context.Context, query string, args ...any) (op.AuthRequest, error) {
	var (
		r        authRequest
		authTime *time.Time
	)
	err := s.pool.QueryRow(ctx, query, args...).Scan(&r.id, &r.clientID, &r.redirectURI, &r.state,
		&r.nonce, &r.scopes, &r.responseType, &r.responseMode, &r.codeChallenge, &r.codeChallengeMethod,
		&r.userID, &r.authSessionID, &authTime, &r.done)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, oidc.ErrInvalidRequest().WithDescription("auth request not found")
	}
	if err != nil {
		return nil, fmt.Errorf("select auth request: %w", err)
	}
	if authTime != nil {
		r.authTime = *authTime
	}
	client, ok := s.clients.Get(r.clientID)
	if !ok {
		return nil, fmt.Errorf("unknown client %q", r.clientID)
	}
	r.audience = append([]string{r.clientID}, client.Audience()...)
	r.amr = s.amr()
	return &r, nil
}

// SaveAuthCode stores the SHA-256 of the code. A done request gets one code.
func (s *Store) SaveAuthCode(ctx context.Context, id, code string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE auth_requests SET code_hash = $2 WHERE id::text = $1 AND done AND code_hash IS NULL`,
		id, sha256Bytes(code))
	if err != nil {
		return fmt.Errorf("save auth code: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return oidc.ErrInvalidRequest().WithDescription("auth request not found or code already issued")
	}
	return nil
}

// DeleteAuthRequest deletes the request, so its code works once.
func (s *Store) DeleteAuthRequest(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM auth_requests WHERE id::text = $1`, id); err != nil {
		return fmt.Errorf("delete auth request: %w", err)
	}
	return nil
}
