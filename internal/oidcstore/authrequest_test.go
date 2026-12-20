package oidcstore_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/internal/clients"
	"github.com/KaloyanYosifov/auth/internal/keys"
	"github.com/KaloyanYosifov/auth/internal/oidcstore"
	"github.com/KaloyanYosifov/auth/pgtest"
)

const clientsFile = `clients:
  - id: money-tracker
    type: public
    redirect_uris:
      - https://money.kyosifov.com/auth/callback
      - moneytracker://auth/callback
    post_logout_redirect_uris:
      - https://money.kyosifov.com/login
      - moneytracker://login
    audience: [mt-api, mt-powersync]
    refresh: true
  - id: todo-grande
    type: public
    redirect_uris:
      - https://todo.kyosifov.com/auth/callback
      - todogrande://auth/callback
    post_logout_redirect_uris:
      - https://todo.kyosifov.com/
      - todogrande://logout
    audience: [tg-api, tg-powersync]
    refresh: true
  - id: my-player
    type: confidential
    secret_env: MY_PLAYER_CLIENT_SECRET
    redirect_uris:
      - https://my-player.kyosifov.com/api/oidc/callback
    post_logout_redirect_uris:
      - https://my-player.kyosifov.com/
      - myplayer://logout
    audience: []
    refresh: false
`

const myPlayerSecret = "my-player-secret"

var redirectURIs = map[string]string{
	"money-tracker": "https://money.kyosifov.com/auth/callback",
	"todo-grande":   "https://todo.kyosifov.com/auth/callback",
	"my-player":     "https://my-player.kyosifov.com/api/oidc/callback",
}

type fixture struct {
	store     *oidcstore.Store
	pool      *pgxpool.Pool
	now       *time.Time
	activeKID string
	kids      []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})

	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(clientsFile), 0o600); err != nil {
		t.Fatalf("write clients file: %v", err)
	}
	registry, err := clients.Load(path, func(name string) string {
		if name == "MY_PLAYER_CLIENT_SECRET" {
			return myPlayerSecret
		}
		return ""
	})
	if err != nil {
		t.Fatalf("load clients: %v", err)
	}

	var pems []byte
	var kids []string
	for range 2 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
		kids = append(kids, keys.KID(pub))
	}
	set, err := keys.Parse(string(pems), kids[0])
	if err != nil {
		t.Fatalf("parse keys: %v", err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f := &fixture{pool: pool, now: &now, activeKID: kids[0], kids: kids}
	f.store = oidcstore.New(pool, registry, set, func() time.Time { return *f.now })
	return f
}

func (f *fixture) insertUser(t *testing.T, email string) string {
	t.Helper()
	var id string
	err := f.pool.QueryRow(context.Background(),
		`INSERT INTO users (id, email, password_hash, role, totp_enabled)
		 VALUES (gen_random_uuid(), $1, 'x', 'user', true) RETURNING id::text`, email).Scan(&id)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return id
}

// insertAuthSession inserts an auth session whose cookie secret is secret.
func (f *fixture) insertAuthSession(t *testing.T, userID, secret string) string {
	t.Helper()
	hash := sha256.Sum256([]byte(secret))
	var id string
	err := f.pool.QueryRow(context.Background(),
		`INSERT INTO auth_sessions (id, user_id, secret_hash, expires_at)
		 VALUES (gen_random_uuid(), $1, $2, $3) RETURNING id::text`,
		userID, hash[:], f.now.Add(30*24*time.Hour)).Scan(&id)
	if err != nil {
		t.Fatalf("insert auth session: %v", err)
	}
	return id
}

func (f *fixture) createRequest(t *testing.T, clientID string, scopes []string) op.AuthRequest {
	t.Helper()
	req, err := f.store.CreateAuthRequest(context.Background(), &oidc.AuthRequest{
		Scopes:              scopes,
		ResponseType:        oidc.ResponseTypeCode,
		ClientID:            clientID,
		RedirectURI:         redirectURIs[clientID],
		State:               "state-1",
		Nonce:               "nonce-1",
		CodeChallenge:       "challenge-1",
		CodeChallengeMethod: oidc.CodeChallengeMethodS256,
	}, "")
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	return req
}

// finish marks the auth request as done for the user, as the login package does.
func (f *fixture) finish(t *testing.T, requestID, userID, authSessionID string) {
	t.Helper()
	_, err := f.pool.Exec(context.Background(),
		`UPDATE auth_requests SET user_id = $2, auth_session_id = $3, auth_time = $4, done = true
		 WHERE id = $1`, requestID, userID, authSessionID, *f.now)
	if err != nil {
		t.Fatalf("finish auth request: %v", err)
	}
}

// oidcErrorType returns the OAuth error code of err, or "" if err is no *oidc.Error.
func oidcErrorType(err error) string {
	var oe *oidc.Error
	if !errors.As(err, &oe) {
		return ""
	}
	return string(oe.ErrorType)
}

func TestAuthRequestRoundTrip(t *testing.T) {
	f := newFixture(t)
	scopes := []string{"openid", "email", "offline_access"}
	created := f.createRequest(t, "todo-grande", scopes)

	got, err := f.store.AuthRequestByID(context.Background(), created.GetID())
	if err != nil {
		t.Fatalf("AuthRequestByID: %v", err)
	}
	if got.GetID() != created.GetID() {
		t.Errorf("ID = %q, want %q", got.GetID(), created.GetID())
	}
	if got.GetClientID() != "todo-grande" {
		t.Errorf("ClientID = %q", got.GetClientID())
	}
	if got.GetRedirectURI() != redirectURIs["todo-grande"] {
		t.Errorf("RedirectURI = %q", got.GetRedirectURI())
	}
	if got.GetState() != "state-1" || got.GetNonce() != "nonce-1" {
		t.Errorf("State, Nonce = %q, %q", got.GetState(), got.GetNonce())
	}
	if !slices.Equal(got.GetScopes(), scopes) {
		t.Errorf("Scopes = %v", got.GetScopes())
	}
	if got.GetResponseType() != oidc.ResponseTypeCode {
		t.Errorf("ResponseType = %q", got.GetResponseType())
	}
	cc := got.GetCodeChallenge()
	if cc == nil || cc.Challenge != "challenge-1" || cc.Method != oidc.CodeChallengeMethodS256 {
		t.Errorf("CodeChallenge = %+v", cc)
	}
	if got.Done() || got.GetSubject() != "" {
		t.Errorf("Done, Subject = %v, %q, want a new request", got.Done(), got.GetSubject())
	}
	if want := []string{"todo-grande", "tg-api", "tg-powersync"}; !slices.Equal(got.GetAudience(), want) {
		t.Errorf("Audience = %v, want %v", got.GetAudience(), want)
	}
	if want := []string{"pwd", "otp"}; !slices.Equal(got.GetAMR(), want) {
		t.Errorf("AMR = %v, want %v", got.GetAMR(), want)
	}
}

func TestAuthRequestExpired(t *testing.T) {
	f := newFixture(t)
	req := f.createRequest(t, "money-tracker", []string{"openid"})

	*f.now = f.now.Add(11 * time.Minute)
	_, err := f.store.AuthRequestByID(context.Background(), req.GetID())
	if oidcErrorType(err) != string(oidc.InvalidRequest) {
		t.Fatalf("AuthRequestByID after 11 minutes = %v, want invalid_request", err)
	}
}

func TestCodeOnlyWhenDone(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	req := f.createRequest(t, "money-tracker", []string{"openid"})

	if err := f.store.SaveAuthCode(ctx, req.GetID(), "code-1"); err == nil {
		t.Fatal("SaveAuthCode passed before the request is done")
	}
	hash := sha256.Sum256([]byte("code-1"))
	if _, err := f.pool.Exec(ctx, `UPDATE auth_requests SET code_hash = $2 WHERE id = $1`, req.GetID(), hash[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AuthRequestByCode(ctx, "code-1"); err == nil {
		t.Fatal("AuthRequestByCode passed before the request is done")
	}

	f.finish(t, req.GetID(), userID, sessionID)
	got, err := f.store.AuthRequestByCode(ctx, "code-1")
	if err != nil {
		t.Fatalf("AuthRequestByCode: %v", err)
	}
	if got.GetSubject() != userID || !got.Done() {
		t.Errorf("Subject, Done = %q, %v", got.GetSubject(), got.Done())
	}
	if !got.GetAuthTime().Equal(*f.now) {
		t.Errorf("AuthTime = %v, want %v", got.GetAuthTime(), *f.now)
	}
}

func TestCodeOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	req := f.createRequest(t, "money-tracker", []string{"openid"})
	f.finish(t, req.GetID(), userID, sessionID)
	if err := f.store.SaveAuthCode(ctx, req.GetID(), "code-1"); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}
	if _, err := f.store.AuthRequestByCode(ctx, "code-1"); err != nil {
		t.Fatalf("AuthRequestByCode: %v", err)
	}

	if err := f.store.DeleteAuthRequest(ctx, req.GetID()); err != nil {
		t.Fatalf("DeleteAuthRequest: %v", err)
	}
	if _, err := f.store.AuthRequestByCode(ctx, "code-1"); err == nil {
		t.Fatal("AuthRequestByCode passed after DeleteAuthRequest")
	}
}

// Two token requests with the same code can both get the auth request before
// DeleteAuthRequest. Only the first one gets tokens.
func TestCodeTokensOnce(t *testing.T) {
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
			req := f.createRequest(t, "money-tracker", []string{"openid", "offline_access"})
			f.finish(t, req.GetID(), userID, sessionID)
			if err := f.store.SaveAuthCode(ctx, req.GetID(), "code-1"); err != nil {
				t.Fatalf("SaveAuthCode: %v", err)
			}
			first, err := f.store.AuthRequestByCode(ctx, "code-1")
			if err != nil {
				t.Fatalf("AuthRequestByCode: %v", err)
			}
			second, err := f.store.AuthRequestByCode(ctx, "code-1")
			if err != nil {
				t.Fatalf("AuthRequestByCode: %v", err)
			}

			if err := create(f.store, first); err != nil {
				t.Fatalf("first token request: %v", err)
			}
			err = create(f.store, second)
			if oidcErrorType(err) != string(oidc.InvalidGrant) {
				t.Fatalf("second token request = %v, want invalid_grant", err)
			}
		})
	}
}

// A done request issues one code. A second call of the op callback gets no
// new code.
func TestCodeSavedOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	req := f.createRequest(t, "money-tracker", []string{"openid"})
	f.finish(t, req.GetID(), userID, sessionID)

	if err := f.store.SaveAuthCode(ctx, req.GetID(), "code-1"); err != nil {
		t.Fatalf("first SaveAuthCode: %v", err)
	}
	if err := f.store.SaveAuthCode(ctx, req.GetID(), "code-2"); err == nil {
		t.Fatal("second SaveAuthCode passed")
	}
	if _, err := f.store.AuthRequestByCode(ctx, "code-2"); err == nil {
		t.Error("AuthRequestByCode passed for the second code")
	}
	if _, err := f.store.AuthRequestByCode(ctx, "code-1"); err != nil {
		t.Errorf("AuthRequestByCode of the first code: %v", err)
	}
}

func TestCodeStoredAsHash(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	userID := f.insertUser(t, "a@example.com")
	sessionID := f.insertAuthSession(t, userID, "secret")
	req := f.createRequest(t, "money-tracker", []string{"openid"})
	f.finish(t, req.GetID(), userID, sessionID)
	code := "plain-code-value"
	if err := f.store.SaveAuthCode(ctx, req.GetID(), code); err != nil {
		t.Fatalf("SaveAuthCode: %v", err)
	}

	var stored []byte
	if err := f.pool.QueryRow(ctx, `SELECT code_hash FROM auth_requests WHERE id = $1`, req.GetID()).Scan(&stored); err != nil {
		t.Fatalf("read code_hash: %v", err)
	}
	want := sha256.Sum256([]byte(code))
	if string(stored) != string(want[:]) {
		t.Errorf("code_hash = %x, want the SHA-256 of the code", stored)
	}
	var plain int
	if err := f.pool.QueryRow(ctx,
		`SELECT count(*) FROM auth_requests WHERE position($1::bytea in code_hash) > 0`, []byte(code)).Scan(&plain); err != nil {
		t.Fatalf("search plain code: %v", err)
	}
	if plain != 0 {
		t.Error("the plain code is in the table")
	}
}

func TestMaxAgeTooLarge(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	create := func(maxAge uint) error {
		_, err := f.store.CreateAuthRequest(ctx, &oidc.AuthRequest{
			MaxAge:              &maxAge,
			Scopes:              []string{"openid"},
			ResponseType:        oidc.ResponseTypeCode,
			ClientID:            "money-tracker",
			RedirectURI:         redirectURIs["money-tracker"],
			CodeChallenge:       "challenge-1",
			CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		}, "")
		return err
	}

	err := create(2147483648)
	if oidcErrorType(err) != string(oidc.InvalidRequest) {
		t.Fatalf("CreateAuthRequest with max_age 2147483648 = %v, want invalid_request", err)
	}
	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM auth_requests`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("auth_requests has %d rows, want 0", n)
	}

	if err := create(2147483647); err != nil {
		t.Errorf("CreateAuthRequest with max_age 2147483647: %v", err)
	}
}
