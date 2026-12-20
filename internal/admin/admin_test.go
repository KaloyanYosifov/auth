package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/internal/config"
	"github.com/KaloyanYosifov/auth/internal/keys"
	"github.com/KaloyanYosifov/auth/internal/server"
	"github.com/KaloyanYosifov/auth/internal/users"
	"github.com/KaloyanYosifov/auth/pgtest"
)

const (
	testIssuer = "https://auth.kyosifov.com"
	mtRedirect = "https://money.kyosifov.com/auth/callback"
)

const clientsFile = `clients:
  - id: money-tracker
    type: public
    redirect_uris:
      - https://money.kyosifov.com/auth/callback
    post_logout_redirect_uris:
      - https://money.kyosifov.com/login
    audience: [mt-api, mt-powersync]
    refresh: true
`

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// insertUser adds an active user without a TOTP secret and returns its ID.
func insertUser(t *testing.T, pool *pgxpool.Pool, email string) string {
	t.Helper()
	id := uuid.NewString()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO users (id, email, password_hash, totp_secret_enc, totp_enabled, role)
		 VALUES ($1, $2, 'hash', '\x01', true, 'user')`, id, email)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return id
}

// insertSession adds an auth session of the user and returns its ID.
func insertSession(t *testing.T, pool *pgxpool.Pool, userID string) string {
	t.Helper()
	id := uuid.NewString()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO auth_sessions (id, user_id, secret_hash, expires_at)
		 VALUES ($1, $2, '\x00', now() + interval '1 day')`, id, userID)
	if err != nil {
		t.Fatalf("insert session: %v", err)
	}
	return id
}

func sessionRevoked(t *testing.T, pool *pgxpool.Pool, id string) bool {
	t.Helper()
	var revoked bool
	err := pool.QueryRow(context.Background(),
		`SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id = $1`, id).Scan(&revoked)
	if err != nil {
		t.Fatal(err)
	}
	return revoked
}

// tokenFromLink returns the token of an invite link and checks the prefix.
func tokenFromLink(t *testing.T, out, issuer string) string {
	t.Helper()
	prefix := issuer + "/invite?token="
	if !strings.HasPrefix(out, prefix) {
		t.Fatalf("output = %q, want prefix %q", out, prefix)
	}
	return strings.TrimSpace(strings.TrimPrefix(out, prefix))
}

func TestInvitePrintsLink(t *testing.T) {
	pool := newPool(t)
	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, nil).Invite(context.Background(), "new@example.com"); err != nil {
		t.Fatalf("Invite: %v", err)
	}
	token := tokenFromLink(t, out.String(), testIssuer)
	inv, err := users.NewStore(pool).CheckInvite(context.Background(), token)
	if err != nil {
		t.Fatalf("CheckInvite: %v", err)
	}
	if inv.Email != "new@example.com" || inv.Role != "user" {
		t.Fatalf("invite = %+v", inv)
	}
}

func TestResetTOTPRevokesSessions(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "reset@example.com")
	sessions := []string{insertSession(t, pool, userID), insertSession(t, pool, userID)}

	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, nil).ResetTOTP(ctx, "reset@example.com"); err != nil {
		t.Fatalf("ResetTOTP: %v", err)
	}
	var enabled bool
	if err := pool.QueryRow(ctx, `SELECT totp_enabled FROM users WHERE id = $1`, userID).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("totp_enabled is still true")
	}
	for _, id := range sessions {
		if !sessionRevoked(t, pool, id) {
			t.Fatalf("session %s is not revoked", id)
		}
	}
	token := tokenFromLink(t, out.String(), testIssuer)
	if _, err := users.NewStore(pool).CheckInvite(ctx, token); err != nil {
		t.Fatalf("CheckInvite: %v", err)
	}
}

func TestRevokeSessions(t *testing.T) {
	pool := newPool(t)
	userID := insertUser(t, pool, "revoke@example.com")
	sessions := []string{insertSession(t, pool, userID), insertSession(t, pool, userID)}
	other := insertSession(t, pool, insertUser(t, pool, "other@example.com"))

	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, nil).RevokeSessions(context.Background(), "revoke@example.com"); err != nil {
		t.Fatalf("RevokeSessions: %v", err)
	}
	for _, id := range sessions {
		if !sessionRevoked(t, pool, id) {
			t.Fatalf("session %s is not revoked", id)
		}
	}
	if sessionRevoked(t, pool, other) {
		t.Fatal("the session of another user was revoked")
	}
	if !strings.Contains(out.String(), "2") {
		t.Fatalf("output = %q, want the count 2", out.String())
	}
}

// insertRefreshToken adds a refresh token of the session and returns its ID.
func insertRefreshToken(t *testing.T, pool *pgxpool.Pool, userID, sessionID string) string {
	t.Helper()
	id := uuid.NewString()
	_, err := pool.Exec(context.Background(),
		`INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, client_id, auth_session_id,
		                             scopes, audience, auth_time, expires_at)
		 VALUES ($1, $2, $1, $3, 'money-tracker', $4, '{openid}', '{mt-api}', now(), now() + interval '1 day')`,
		id, userID, randomBytes(t, 32), sessionID)
	if err != nil {
		t.Fatalf("insert refresh token: %v", err)
	}
	return id
}

func disabledAt(t *testing.T, pool *pgxpool.Pool, userID string) *time.Time {
	t.Helper()
	var at *time.Time
	err := pool.QueryRow(context.Background(), `SELECT disabled_at FROM users WHERE id = $1`, userID).Scan(&at)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestDisableUser(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "disable@example.com")
	session := insertSession(t, pool, userID)
	token := insertRefreshToken(t, pool, userID, session)

	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, nil).DisableUser(ctx, "disable@example.com"); err != nil {
		t.Fatalf("DisableUser: %v", err)
	}
	if disabledAt(t, pool, userID) == nil {
		t.Fatal("disabled_at is not set")
	}
	if !sessionRevoked(t, pool, session) {
		t.Fatal("the session is not revoked")
	}
	var tokenRevoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE id = $1`, token).
		Scan(&tokenRevoked); err != nil {
		t.Fatal(err)
	}
	if !tokenRevoked {
		t.Fatal("the refresh token is not revoked")
	}
	if want := "disabled disable@example.com, revoked sessions: 1\n"; out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
}

func TestDisableUserTwice(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "twice@example.com")
	insertSession(t, pool, userID)
	a := New(pool, io.Discard, testIssuer, nil)
	if err := a.DisableUser(ctx, "twice@example.com"); err != nil {
		t.Fatalf("first DisableUser: %v", err)
	}
	first := disabledAt(t, pool, userID)

	var out bytes.Buffer
	a.out = &out
	if err := a.DisableUser(ctx, "twice@example.com"); err != nil {
		t.Fatalf("second DisableUser: %v", err)
	}
	if second := disabledAt(t, pool, userID); second == nil || !second.Equal(*first) {
		t.Fatalf("disabled_at = %v, want %v", second, first)
	}
	if want := "disabled twice@example.com, revoked sessions: 0\n"; out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
}

func TestEnableUser(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "enable@example.com")
	_, err := pool.Exec(ctx,
		`UPDATE users SET disabled_at = now(), failed_logins = 5, locked_until = now() + interval '1 hour'
		 WHERE id = $1`, userID)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := New(pool, &out, testIssuer, nil).EnableUser(ctx, "enable@example.com"); err != nil {
		t.Fatalf("EnableUser: %v", err)
	}
	var disabled, locked bool
	var failed int
	err = pool.QueryRow(ctx,
		`SELECT disabled_at IS NOT NULL, locked_until IS NOT NULL, failed_logins FROM users WHERE id = $1`,
		userID).Scan(&disabled, &locked, &failed)
	if err != nil {
		t.Fatal(err)
	}
	if disabled || locked || failed != 0 {
		t.Fatalf("disabled = %v, locked = %v, failed_logins = %d", disabled, locked, failed)
	}
	if want := "enabled enable@example.com\n"; out.String() != want {
		t.Fatalf("output = %q, want %q", out.String(), want)
	}
}

func TestResetTOTPRefusesDisabledUser(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	userID := insertUser(t, pool, "off@example.com")
	if _, err := pool.Exec(ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, userID); err != nil {
		t.Fatal(err)
	}

	err := New(pool, io.Discard, testIssuer, nil).ResetTOTP(ctx, "off@example.com")
	want := "user off@example.com is disabled, run admin enable-user first"
	if err == nil || err.Error() != want {
		t.Fatalf("ResetTOTP error = %v, want %q", err, want)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM invites`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("invites has %d rows, want 0", n)
	}
}

func TestUnknownEmail(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	a := New(pool, io.Discard, testIssuer, nil)
	want := a.RevokeSessions(ctx, "nobody@example.com")
	if want == nil {
		t.Fatal("RevokeSessions passed for an unknown email")
	}
	if err := a.DisableUser(ctx, "nobody@example.com"); !errors.Is(err, want) {
		t.Fatalf("DisableUser error = %v, want %v", err, want)
	}
	if err := a.EnableUser(ctx, "nobody@example.com"); !errors.Is(err, want) {
		t.Fatalf("EnableUser error = %v, want %v", err, want)
	}
}

// testServer is a running auth-server on a localhost issuer.
type testServer struct {
	t      *testing.T
	issuer string
	c      *http.Client
}

// startServer starts auth-server on pool. The issuer is known before New, so
// that a caller can give it to the admin commands.
func startServer(t *testing.T, pool *pgxpool.Pool, totpKey []byte) *testServer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	clients := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(clients, []byte(clientsFile), 0o600); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewUnstartedServer(nil)
	issuer := "http://" + ts.Listener.Addr().String()
	vars := map[string]string{
		"AUTH_ISSUER":             issuer,
		"DATABASE_URL":            "postgres://unused",
		"AUTH_SIGNING_KEYS":       string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"AUTH_SIGNING_KEY_ACTIVE": keys.KID(pub),
		"AUTH_CLIENTS_FILE":       clients,
		"AUTH_CRYPTO_KEY":         base64.StdEncoding.EncodeToString(randomBytes(t, 32)),
		"TOTP_ENC_KEY":            base64.StdEncoding.EncodeToString(totpKey),
		"COOKIE_SECURE":           "false",
	}
	cfg, err := config.Load(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	srv, err := server.New(cfg, pool, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts.Config.Handler = srv.Handler
	ts.Start()
	t.Cleanup(ts.Close)

	host := ts.Listener.Addr().String()
	return &testServer{t: t, issuer: issuer, c: &http.Client{
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Host != host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}}
}

func (s *testServer) do(req *http.Request) *http.Response {
	s.t.Helper()
	resp, err := s.c.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

func (s *testServer) post(path string, form url.Values) *http.Response {
	s.t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", s.issuer)
	return s.do(req)
}

// login logs in to money-tracker with the password and then a second factor:
// path is /login/totp or /login/recovery, field and value its form field. It
// returns the sub of the access token. Each login starts with an empty cookie jar.
func (s *testServer) login(email, password, path, field, value string) string {
	t := s.t
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.c.Jar = jar
	verifier := base64.RawURLEncoding.EncodeToString(randomBytes(t, 32))
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id":             {"money-tracker"},
		"redirect_uri":          {mtRedirect},
		"response_type":         {"code"},
		"scope":                 {"openid email offline_access"},
		"state":                 {"state-1"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	req, err := http.NewRequest(http.MethodGet, s.issuer+"/authorize?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := s.do(req)
	id := resp.Request.URL.Query().Get("authRequestID")
	if resp.Request.URL.Path != "/login" || id == "" {
		t.Fatalf("/authorize: %d %s", resp.StatusCode, resp.Request.URL)
	}
	resp = s.post("/login", url.Values{"authRequestID": {id}, "email": {email}, "password": {password}})
	if resp.Request.URL.Path != "/login/totp" {
		t.Fatalf("after password: %d %s", resp.StatusCode, resp.Request.URL)
	}
	resp = s.post(path, url.Values{"authRequestID": {id}, field: {value}})
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("after %s: %d %q", path, resp.StatusCode, resp.Header.Get("Location"))
	}

	party, err := rp.NewRelyingPartyOIDC(context.Background(), s.issuer, "money-tracker", "", mtRedirect,
		[]string{"openid", "email", "offline_access"},
		rp.WithAuthStyle(oauth2.AuthStyleInParams),
		rp.WithVerifierOpts(rp.WithSupportedSigningAlgorithms("EdDSA")))
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), loc.Query().Get("code"), party,
		rp.WithCodeVerifier(verifier))
	if err != nil {
		t.Fatalf("CodeExchange: %v", err)
	}
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(tokens.AccessToken, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Subject
}

func totpCode(t *testing.T, secret string) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestCreateUserCanLogIn(t *testing.T) {
	pool := newPool(t)
	totpKey := randomBytes(t, 32)
	srv := startServer(t, pool, totpKey)
	secret, _, err := auth.NewTOTPSecret("test", "create@example.com")
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err = New(pool, &out, srv.issuer, totpKey).CreateUser(context.Background(), "create@example.com", "a long test password", secret)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	userID := strings.TrimSpace(out.String())
	if _, err := uuid.Parse(userID); err != nil {
		t.Fatalf("output = %q, want a user ID", out.String())
	}
	sub := srv.login("create@example.com", "a long test password", "/login/totp", "code", totpCode(t, secret))
	if sub != userID {
		t.Fatalf("sub = %q, want %q", sub, userID)
	}
}

func TestCreateUserRefusedOnNonLocalhost(t *testing.T) {
	pool := newPool(t)
	var out bytes.Buffer
	err := New(pool, &out, testIssuer, randomBytes(t, 32)).CreateUser(context.Background(), "prod@example.com", "a long test password", "")
	if err == nil {
		t.Fatal("CreateUser passed on a non-localhost issuer")
	}
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM users`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("users has %d rows, want 0", n)
	}
}

func TestCreateUserDuplicateEmail(t *testing.T) {
	pool := newPool(t)
	a := New(pool, io.Discard, "http://localhost:8090", randomBytes(t, 32))
	if err := a.CreateUser(context.Background(), "dup@example.com", "a long test password", ""); err != nil {
		t.Fatalf("first CreateUser: %v", err)
	}
	if err := a.CreateUser(context.Background(), "dup@example.com", "a long test password", ""); err == nil {
		t.Fatal("second CreateUser with the same email passed")
	}
}
