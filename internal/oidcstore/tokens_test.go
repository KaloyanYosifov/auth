package oidcstore_test

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/metrics"
	"github.com/KaloyanYosifov/auth/internal/oidcstore"
)

var loginScopes = []string{"openid", "email", "offline_access"}

// login runs a finished code flow for the client and returns the refresh token.
func (f *fixture) login(t *testing.T, clientID, userID, authSessionID string) string {
	t.Helper()
	ctx := context.Background()
	req := f.createRequest(t, clientID, loginScopes)
	f.finish(t, req.GetID(), userID, authSessionID)
	done, err := f.store.AuthRequestByID(ctx, req.GetID())
	if err != nil {
		t.Fatalf("AuthRequestByID: %v", err)
	}
	_, refresh, _, err := f.store.CreateAccessAndRefreshTokens(ctx, done, "")
	if err != nil {
		t.Fatalf("CreateAccessAndRefreshTokens: %v", err)
	}
	return refresh
}

// refresh runs the refresh grant as op does and returns the new refresh token.
func (f *fixture) refresh(t *testing.T, token string) (string, error) {
	t.Helper()
	ctx := context.Background()
	req, err := f.store.TokenRequestByRefreshToken(ctx, token)
	if err != nil {
		return "", err
	}
	_, next, _, err := f.store.CreateAccessAndRefreshTokens(ctx, req, token)
	return next, err
}

func (f *fixture) mustRefresh(t *testing.T, token string) string {
	t.Helper()
	next, err := f.refresh(t, token)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	return next
}

func (f *fixture) assertRefreshFails(t *testing.T, token, name string) {
	t.Helper()
	_, err := f.refresh(t, token)
	if got := oidcErrorType(err); got != string(oidc.InvalidGrant) {
		t.Errorf("refresh of %s: error %v (%q), want invalid_grant", name, err, got)
	}
}

func TestNewLoginCreatesRefresh(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	req := f.createRequest(t, "money-tracker", loginScopes)
	f.finish(t, req.GetID(), userID, sessionID)
	done, err := f.store.AuthRequestByID(ctx, req.GetID())
	if err != nil {
		t.Fatalf("AuthRequestByID: %v", err)
	}

	accessID, refresh, exp, err := f.store.CreateAccessAndRefreshTokens(ctx, done, "")
	if err != nil {
		t.Fatalf("CreateAccessAndRefreshTokens: %v", err)
	}
	if accessID == "" || refresh == "" {
		t.Fatalf("access ID %q, refresh %q, want both set", accessID, refresh)
	}
	if want := f.now.Add(10 * time.Minute); !exp.Equal(want) {
		t.Errorf("expiration = %v, want %v", exp, want)
	}

	var (
		clientID, authSessionID, owner string
		audience                       []string
	)
	err = f.pool.QueryRow(ctx,
		`SELECT client_id, auth_session_id::text, user_id::text, audience FROM refresh_tokens`).
		Scan(&clientID, &authSessionID, &owner, &audience)
	if err != nil {
		t.Fatalf("read refresh token: %v", err)
	}
	if clientID != "money-tracker" || authSessionID != sessionID || owner != userID {
		t.Errorf("row = %s, %s, %s", clientID, authSessionID, owner)
	}
	if want := []string{"money-tracker", "mt-api", "mt-powersync"}; !slices.Equal(audience, want) {
		t.Errorf("audience = %v, want %v", audience, want)
	}
}

func TestRotateKeepsSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	first := f.login(t, "money-tracker", userID, sessionID)

	second := f.mustRefresh(t, first)
	if second == first {
		t.Fatal("refresh returned the same token")
	}
	req, err := f.store.TokenRequestByRefreshToken(ctx, second)
	if err != nil {
		t.Fatalf("TokenRequestByRefreshToken: %v", err)
	}
	if req.GetClientID() != "money-tracker" || req.GetSubject() != userID {
		t.Errorf("client, subject = %q, %q", req.GetClientID(), req.GetSubject())
	}
	if want := []string{"money-tracker", "mt-api", "mt-powersync"}; !slices.Equal(req.GetAudience(), want) {
		t.Errorf("audience = %v, want %v", req.GetAudience(), want)
	}

	var sessions int
	if err := f.pool.QueryRow(ctx,
		`SELECT count(DISTINCT auth_session_id) FROM refresh_tokens WHERE auth_session_id = $1`, sessionID).
		Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	var tokens int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE auth_session_id = $1`, sessionID).
		Scan(&tokens); err != nil {
		t.Fatalf("count tokens: %v", err)
	}
	if sessions != 1 || tokens != 2 {
		t.Errorf("sessions, tokens = %d, %d, want 1, 2", sessions, tokens)
	}
}

func TestReuseIsInvalidGrant(t *testing.T) {
	f := newFixture(t)
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	mtOld := f.login(t, "money-tracker", userID, sessionID)
	tg := f.login(t, "todo-grande", userID, sessionID)
	mtNew := f.mustRefresh(t, mtOld)

	f.assertRefreshFails(t, mtOld, "the old money-tracker token")
	f.assertRefreshFails(t, tg, "the todo-grande token of the same auth session")
	f.assertRefreshFails(t, mtNew, "the new money-tracker token")
}

func TestTokenCounters(t *testing.T) {
	f := newFixture(t)
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	codeOK := metrics.TokenGrants.Value("authorization_code", "ok")
	refreshInvalid := metrics.TokenGrants.Value("refresh_token", "invalid_grant")
	reuse := metrics.RefreshReuse.Value()

	old := f.login(t, "money-tracker", userID, sessionID)
	if got := metrics.TokenGrants.Value("authorization_code", "ok"); got != codeOK+1 {
		t.Errorf("authorization_code ok = %d, want %d", got, codeOK+1)
	}
	f.mustRefresh(t, old)
	f.assertRefreshFails(t, old, "the rotated token")
	if got := metrics.TokenGrants.Value("refresh_token", "invalid_grant"); got != refreshInvalid+1 {
		t.Errorf("refresh_token invalid_grant = %d, want %d", got, refreshInvalid+1)
	}
	if got := metrics.RefreshReuse.Value(); got != reuse+1 {
		t.Errorf("refresh reuse = %d, want %d", got, reuse+1)
	}
}

func TestReuseIsLogged(t *testing.T) {
	f := newFixture(t)
	var buf bytes.Buffer
	f.store.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")

	old := f.login(t, "todo-grande", userID, sessionID)
	f.mustRefresh(t, old)
	f.assertRefreshFails(t, old, "the rotated token")

	out := buf.String()
	for _, want := range []string{"refresh token reused", "user_id=" + userID, "client_id=todo-grande", "auth_session_id=" + sessionID} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q does not contain %q", out, want)
		}
	}
}

func TestTerminateSessionRevokesAllClients(t *testing.T) {
	f := newFixture(t)
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	otherSessionID := f.insertAuthSession(t, userID, "other-secret")
	mt := f.login(t, "money-tracker", userID, sessionID)
	tg := f.login(t, "todo-grande", userID, sessionID)
	other := f.login(t, "money-tracker", userID, otherSessionID)
	end := &op.EndSessionRequest{
		UserID:      userID,
		ClientID:    "money-tracker",
		RedirectURI: "https://money.kyosifov.com/login",
	}

	badCtx := oidcstore.WithSessionCookie(context.Background(), sessionID+".wrong")
	if _, err := f.store.TerminateSessionFromRequest(badCtx, end); err != nil {
		t.Fatalf("TerminateSessionFromRequest with a wrong secret: %v", err)
	}
	mt = f.mustRefresh(t, mt)

	ctx := oidcstore.WithSessionCookie(context.Background(), sessionID+".secret")
	redirect, err := f.store.TerminateSessionFromRequest(ctx, end)
	if err != nil {
		t.Fatalf("TerminateSessionFromRequest: %v", err)
	}
	if redirect != end.RedirectURI {
		t.Errorf("redirect = %q, want %q", redirect, end.RedirectURI)
	}
	f.assertRefreshFails(t, mt, "money-tracker")
	f.assertRefreshFails(t, tg, "todo-grande")
	f.mustRefresh(t, other)
}

func TestRevokeOtherClientsToken(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	token := f.login(t, "money-tracker", userID, sessionID)

	owner, tokenID, err := f.store.GetRefreshTokenInfo(ctx, "todo-grande", token)
	if err != nil {
		t.Fatalf("GetRefreshTokenInfo: %v", err)
	}
	if owner != userID || tokenID == "" {
		t.Fatalf("owner, token ID = %q, %q", owner, tokenID)
	}
	if err := f.store.RevokeToken(ctx, tokenID, owner, "todo-grande"); err == nil {
		t.Error("RevokeToken with another client passed")
	}
	token = f.mustRefresh(t, token)

	owner, tokenID, err = f.store.GetRefreshTokenInfo(ctx, "money-tracker", token)
	if err != nil {
		t.Fatalf("GetRefreshTokenInfo: %v", err)
	}
	if err := f.store.RevokeToken(ctx, tokenID, owner, "money-tracker"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	f.assertRefreshFails(t, token, "the revoked token")
}

// A user disabled between the login and the code exchange gets no tokens.
func TestCodeExchangeRefusesDisabledUser(t *testing.T) {
	for name, create := range map[string]func(*oidcstore.Store, op.AuthRequest) error{
		"access token": func(s *oidcstore.Store, r op.AuthRequest) error {
			_, _, err := s.CreateAccessToken(context.Background(), r)
			return err
		},
		"access and refresh tokens": func(s *oidcstore.Store, r op.AuthRequest) error {
			_, _, _, err := s.CreateAccessAndRefreshTokens(context.Background(), r, "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			userID := f.insertUser(t, "a@example.com")
			sessionID := f.insertAuthSession(t, userID, "secret")
			req := f.createRequest(t, "money-tracker", loginScopes)
			f.finish(t, req.GetID(), userID, sessionID)
			done, err := f.store.AuthRequestByID(ctx, req.GetID())
			if err != nil {
				t.Fatalf("AuthRequestByID: %v", err)
			}
			if _, err := f.pool.Exec(ctx, `UPDATE users SET disabled_at = $2 WHERE id = $1`, userID, *f.now); err != nil {
				t.Fatal(err)
			}

			err = create(f.store, done)
			if oidcErrorType(err) != string(oidc.InvalidGrant) {
				t.Fatalf("token request = %v, want invalid_grant", err)
			}
			var tokens int
			if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens`).Scan(&tokens); err != nil {
				t.Fatal(err)
			}
			if tokens != 0 {
				t.Errorf("refresh tokens = %d, want 0", tokens)
			}
		})
	}
}

func TestRefreshErrorMapsDisabled(t *testing.T) {
	if got := oidcErrorType(oidcstore.RefreshError(auth.ErrUserDisabled)); got != string(oidc.InvalidGrant) {
		t.Errorf("error type = %q, want invalid_grant", got)
	}
}
