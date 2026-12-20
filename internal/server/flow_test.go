package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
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
	"slices"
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

	"github.com/KaloyanYosifov/auth/authverify"
	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/internal/config"
	"github.com/KaloyanYosifov/auth/internal/keys"
	"github.com/KaloyanYosifov/auth/pgtest"
	"github.com/KaloyanYosifov/auth/secretbox"
)

// clientsFile is the production client file of the plan.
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

const (
	testPassword   = "correct horse battery"
	myPlayerSecret = "my-player-test-secret"

	mtRedirect = "https://money.kyosifov.com/auth/callback"
	tgRedirect = "https://todo.kyosifov.com/auth/callback"
	mpRedirect = "https://my-player.kyosifov.com/api/oidc/callback"
)

// testKeys are two signing keys in one PEM string, shared by all tests.
type testKeys struct {
	pem  string
	kids [2]string
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	var k testKeys
	for i := range 2 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		k.pem += string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		k.kids[i] = keys.KID(pub)
	}
	return k
}

type env struct {
	t        *testing.T
	pool     *pgxpool.Pool
	keys     testKeys
	totpKey  []byte
	issuer   string
	srv      *httptest.Server
	clients  string
	cryptKey string
}

// newEnv starts a database and a server whose active key is the first key.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{
		t:       t,
		pool:    pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate}),
		keys:    newTestKeys(t),
		totpKey: randomBytes(t, 32),
	}
	e.clients = filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(e.clients, []byte(clientsFile), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cryptKey = base64.StdEncoding.EncodeToString(randomBytes(t, 32))
	e.srv = e.startServer(e.keys.kids[0])
	e.issuer = e.srv.URL
	return e
}

// startServer starts a server on the database of e with the given active key.
func (e *env) startServer(activeKID string) *httptest.Server {
	t := e.t
	t.Helper()
	ts := httptest.NewUnstartedServer(nil)
	issuer := "http://" + ts.Listener.Addr().String()
	vars := map[string]string{
		"AUTH_ISSUER":             issuer,
		"DATABASE_URL":            "postgres://unused",
		"AUTH_SIGNING_KEYS":       e.keys.pem,
		"AUTH_SIGNING_KEY_ACTIVE": activeKID,
		"AUTH_CLIENTS_FILE":       e.clients,
		"AUTH_CRYPTO_KEY":         e.cryptKey,
		"TOTP_ENC_KEY":            base64.StdEncoding.EncodeToString(e.totpKey),
		"COOKIE_SECURE":           "false",
	}
	cfg, err := config.Load(func(k string) string { return vars[k] })
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	// clients.Load reads the secret of my-player from the environment.
	t.Setenv("MY_PLAYER_CLIENT_SECRET", myPlayerSecret)
	srv, err := New(cfg, e.pool, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts.Config.Handler = srv.Handler
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

type testUser struct {
	id, email, secret string
}

// addUser adds a user with testPassword and a TOTP secret.
func (e *env) addUser(email string) testUser {
	t := e.t
	t.Helper()
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := auth.NewTOTPSecret("test", email)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	sealed, err := secretbox.Seal(e.totpKey, []byte(secret), id)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.pool.Exec(context.Background(),
		`INSERT INTO users (id, email, password_hash, totp_secret_enc, totp_enabled, role)
		 VALUES ($1, $2, $3, $4, true, 'user')`, id, email, hash, sealed)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return testUser{id: id, email: email, secret: secret}
}

// browser has a cookie jar and follows redirects only on the auth host.
type browser struct {
	e *env
	c *http.Client
}

func (e *env) browser() *browser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	host := e.srv.Listener.Addr().String()
	return &browser{e: e, c: &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if req.URL.Host != host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}}
}

type response struct {
	status int
	header http.Header
	url    *url.URL
	body   string
}

func (b *browser) do(req *http.Request) response {
	t := b.e.t
	t.Helper()
	resp, err := b.c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, url: resp.Request.URL, body: string(body)}
}

func (b *browser) get(rawURL string) response {
	b.e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return b.do(req)
}

func (b *browser) post(path string, form url.Values) response {
	b.e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.e.issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", b.e.issuer)
	return b.do(req)
}

func isLoginForm(r response) bool {
	return r.status == http.StatusOK && r.url.Path == "/login" && strings.Contains(r.body, `name="password"`)
}

// authorizeParams are the parameters of an /authorize request.
type authorizeParams struct {
	clientID, redirectURI, scope, challenge string
}

func (e *env) authorizeURL(p authorizeParams) string {
	q := url.Values{
		"client_id":     {p.clientID},
		"redirect_uri":  {p.redirectURI},
		"response_type": {"code"},
		"scope":         {p.scope},
		"state":         {"state-1"},
	}
	if p.challenge != "" {
		q.Set("code_challenge", p.challenge)
		q.Set("code_challenge_method", "S256")
	}
	return e.issuer + "/authorize?" + q.Encode()
}

// codeFrom returns the code of a redirect to the client.
func codeFrom(t *testing.T, r response, redirectURI string) string {
	t.Helper()
	if r.status != http.StatusFound && r.status != http.StatusSeeOther {
		t.Fatalf("status = %d, want a redirect to the client; body: %s", r.status, r.body)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Scheme + "://" + loc.Host + loc.Path; got != redirectURI {
		t.Fatalf("redirect to %s, want %s", loc, redirectURI)
	}
	if loc.Query().Get("state") != "state-1" {
		t.Fatalf("state = %q", loc.Query().Get("state"))
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %s", loc)
	}
	return code
}

// login runs /authorize, the password and the TOTP step, and returns the code.
func (b *browser) login(u testUser, p authorizeParams) string {
	t := b.e.t
	t.Helper()
	r := b.get(b.e.authorizeURL(p))
	if !isLoginForm(r) {
		t.Fatalf("/authorize did not show the login form: %d %s", r.status, r.url)
	}
	id := r.url.Query().Get("authRequestID")
	r = b.post("/login", url.Values{"authRequestID": {id}, "email": {u.email}, "password": {testPassword}})
	if r.url.Path != "/login/totp" {
		t.Fatalf("after password: %d %s", r.status, r.url)
	}
	code, err := totp.GenerateCode(u.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r = b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {code}})
	return codeFrom(t, r, p.redirectURI)
}

func pkce() (verifier, challenge string) {
	verifier = base64.RawURLEncoding.EncodeToString([]byte(uuid.NewString() + uuid.NewString()))
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (e *env) rp(clientID, secret, redirectURI string, scopes ...string) rp.RelyingParty {
	t := e.t
	t.Helper()
	style := oauth2.AuthStyleInParams
	if secret != "" {
		style = oauth2.AuthStyleInHeader
	}
	party, err := rp.NewRelyingPartyOIDC(context.Background(), e.issuer, clientID, secret, redirectURI, scopes,
		rp.WithAuthStyle(style),
		rp.WithVerifierOpts(rp.WithSupportedSigningAlgorithms("EdDSA")))
	if err != nil {
		t.Fatalf("NewRelyingPartyOIDC: %v", err)
	}
	return party
}

var appScopes = []string{"openid", "email", "offline_access"}

// loginApp logs in to a public client and exchanges the code.
func (e *env) loginApp(b *browser, u testUser, clientID, redirectURI string) *oidc.Tokens[*oidc.IDTokenClaims] {
	t := e.t
	t.Helper()
	verifier, challenge := pkce()
	code := b.login(u, authorizeParams{clientID: clientID, redirectURI: redirectURI,
		scope: strings.Join(appScopes, " "), challenge: challenge})
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code,
		e.rp(clientID, "", redirectURI, appScopes...), rp.WithCodeVerifier(verifier))
	if err != nil {
		t.Fatalf("CodeExchange: %v", err)
	}
	return tokens
}

// verify checks token with an authverify verifier for audience.
func (e *env) verify(audience, token string) (userID, email string, ok bool) {
	t := e.t
	t.Helper()
	v, err := authverify.New(authverify.Config{Issuer: e.issuer, JWKSURL: e.issuer + "/keys", Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	h := v.RequireUser(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		userID = authverify.UserID(r.Context())
		email = authverify.Email(r.Context())
		ok = true
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(httptest.NewRecorder(), req)
	return userID, email, ok
}

func oidcErrorType(err error) string {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		return re.ErrorCode
	}
	var oe *oidc.Error
	if errors.As(err, &oe) {
		return string(oe.ErrorType)
	}
	return ""
}

func TestCORSPreflight(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/oauth/token", "/revoke", "/end_session", "/keys"} {
		for origin, allowed := range map[string]bool{"https://todo.kyosifov.com": true, "https://evil.example": false} {
			req, err := http.NewRequest(http.MethodOptions, e.issuer+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Origin", origin)
			req.Header.Set("Access-Control-Request-Method", http.MethodPost)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			got := resp.Header.Get("Access-Control-Allow-Origin")
			if allowed && got != origin {
				t.Errorf("%s from %s: Allow-Origin = %q, want %q", path, origin, got, origin)
			}
			if !allowed && got != "" {
				t.Errorf("%s from %s: Allow-Origin = %q, want none", path, origin, got)
			}
			if c := resp.Header.Get("Access-Control-Allow-Credentials"); c != "" {
				t.Errorf("%s from %s: Allow-Credentials = %q", path, origin, c)
			}
		}
	}
}

func TestCORSLoginPage(t *testing.T) {
	e := newEnv(t)
	req, err := http.NewRequest(http.MethodOptions, e.issuer+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://todo.kyosifov.com")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Allow-Origin = %q, want none", got)
	}
}

func TestMetricsNotOnMainPort(t *testing.T) {
	e := newEnv(t)
	main := e.browser().get(e.issuer + "/metrics")
	if main.status != http.StatusNotFound || strings.Contains(main.body, "auth_logins_total") {
		t.Errorf("GET /metrics on the main port: status = %d, want 404 without metrics\n%s", main.status, main.body)
	}

	rec := httptest.NewRecorder()
	NewMetrics(":0").Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "auth_logins_total") {
		t.Errorf("GET /metrics on the metrics server: status = %d\n%s", rec.Code, rec.Body.String())
	}
}

func TestDiscovery(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc oidc.DiscoveryConfiguration
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"issuer":                 e.issuer,
		"authorization_endpoint": e.issuer + "/authorize",
		"token_endpoint":         e.issuer + "/oauth/token",
		"introspection_endpoint": e.issuer + "/oauth/introspect",
		"userinfo_endpoint":      e.issuer + "/userinfo",
		"revocation_endpoint":    e.issuer + "/revoke",
		"end_session_endpoint":   e.issuer + "/end_session",
		"jwks_uri":               e.issuer + "/keys",
	}
	got := map[string]string{
		"issuer":                 doc.Issuer,
		"authorization_endpoint": doc.AuthorizationEndpoint,
		"token_endpoint":         doc.TokenEndpoint,
		"introspection_endpoint": doc.IntrospectionEndpoint,
		"userinfo_endpoint":      doc.UserinfoEndpoint,
		"revocation_endpoint":    doc.RevocationEndpoint,
		"end_session_endpoint":   doc.EndSessionEndpoint,
		"jwks_uri":               doc.JwksURI,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if !slices.Contains(doc.CodeChallengeMethodsSupported, oidc.CodeChallengeMethodS256) {
		t.Errorf("code_challenge_methods_supported = %v, want S256", doc.CodeChallengeMethodsSupported)
	}
}

func TestCodePKCE(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("pkce@example.com")
	tokens := e.loginApp(e.browser(), u, "money-tracker", mtRedirect)

	for aud, want := range map[string]bool{"mt-api": true, "mt-powersync": true, "tg-api": false} {
		sub, email, ok := e.verify(aud, tokens.AccessToken)
		if ok != want {
			t.Fatalf("audience %s: ok = %v, want %v", aud, ok, want)
		}
		if ok && (sub != u.id || email != u.email) {
			t.Fatalf("audience %s: sub = %q, email = %q", aud, sub, email)
		}
	}
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(tokens.AccessToken, &claims); err != nil {
		t.Fatal(err)
	}
	if got := claims.ExpiresAt.Sub(claims.IssuedAt.Time); got != 10*time.Minute {
		t.Fatalf("lifetime = %s, want 10m", got)
	}
	if tokens.RefreshToken == "" {
		t.Fatal("no refresh token")
	}
}

func TestWrongVerifier(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("verifier@example.com")
	_, challenge := pkce()
	code := e.browser().login(u, authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: "openid email offline_access", challenge: challenge})
	wrong, _ := pkce()
	_, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code,
		e.rp("money-tracker", "", mtRedirect, appScopes...), rp.WithCodeVerifier(wrong))
	if got := oidcErrorType(err); got != string(oidc.InvalidGrant) {
		t.Fatalf("error = %v (%q), want invalid_grant", err, got)
	}
}

func TestNoPKCE(t *testing.T) {
	e := newEnv(t)
	r := e.browser().get(e.authorizeURL(authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: "openid email"}))
	if isLoginForm(r) {
		t.Fatal("/authorize without code_challenge showed the login form")
	}
	if r.status == http.StatusFound || r.status == http.StatusSeeOther {
		loc, _ := url.Parse(r.header.Get("Location"))
		if loc == nil || loc.Query().Get("error") == "" {
			t.Fatalf("redirect without error: %s", r.header.Get("Location"))
		}
		return
	}
	if r.status < 400 {
		t.Fatalf("status = %d, want an error", r.status)
	}
}

func TestExactRedirectURI(t *testing.T) {
	e := newEnv(t)
	_, challenge := pkce()
	for _, uri := range []string{mtRedirect + "/extra", mtRedirect + "?x=1"} {
		r := e.browser().get(e.authorizeURL(authorizeParams{clientID: "money-tracker", redirectURI: uri,
			scope: "openid email", challenge: challenge}))
		if r.status == http.StatusFound || r.status == http.StatusSeeOther {
			t.Fatalf("%s: redirect to %s, want an error page", uri, r.header.Get("Location"))
		}
		if r.status < 400 {
			t.Fatalf("%s: status = %d, want an error", uri, r.status)
		}
	}
}

func TestCodeReuse(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("reuse@example.com")
	verifier, challenge := pkce()
	code := e.browser().login(u, authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: "openid email offline_access", challenge: challenge})
	party := e.rp("money-tracker", "", mtRedirect, appScopes...)
	if _, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code, party, rp.WithCodeVerifier(verifier)); err != nil {
		t.Fatalf("first exchange: %v", err)
	}
	if _, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code, party, rp.WithCodeVerifier(verifier)); err == nil {
		t.Fatal("second exchange passed")
	}
}

func refresh(e *env, clientID, redirectURI, token string) (*oidc.Tokens[*oidc.IDTokenClaims], error) {
	return rp.RefreshTokens[*oidc.IDTokenClaims](context.Background(),
		e.rp(clientID, "", redirectURI, appScopes...), token, "", "")
}

func TestRefreshRotation(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("refresh@example.com")
	tokens := e.loginApp(e.browser(), u, "money-tracker", mtRedirect)

	next, err := refresh(e, "money-tracker", mtRedirect, tokens.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if next.RefreshToken == "" || next.RefreshToken == tokens.RefreshToken {
		t.Fatal("refresh did not give a new refresh token")
	}
	if _, err := refresh(e, "money-tracker", mtRedirect, tokens.RefreshToken); err == nil {
		t.Fatal("old refresh token passed")
	}
	if _, err := refresh(e, "money-tracker", mtRedirect, next.RefreshToken); err == nil {
		t.Fatal("new refresh token passed after reuse")
	}
}

func TestSSOSecondClient(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("sso@example.com")
	b := e.browser()
	e.loginApp(b, u, "money-tracker", mtRedirect)

	verifier, challenge := pkce()
	r := b.get(e.authorizeURL(authorizeParams{clientID: "todo-grande", redirectURI: tgRedirect,
		scope: strings.Join(appScopes, " "), challenge: challenge}))
	code := codeFrom(t, r, tgRedirect)
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code,
		e.rp("todo-grande", "", tgRedirect, appScopes...), rp.WithCodeVerifier(verifier))
	if err != nil {
		t.Fatalf("CodeExchange: %v", err)
	}
	if sub, _, ok := e.verify("tg-api", tokens.AccessToken); !ok || sub != u.id {
		t.Fatalf("tg-api: ok = %v, sub = %q", ok, sub)
	}
}

func TestEndSessionRevokesAllClients(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("logout@example.com")
	b := e.browser()
	mt := e.loginApp(b, u, "money-tracker", mtRedirect)

	verifier, challenge := pkce()
	code := codeFrom(t, b.get(e.authorizeURL(authorizeParams{clientID: "todo-grande", redirectURI: tgRedirect,
		scope: strings.Join(appScopes, " "), challenge: challenge})), tgRedirect)
	tg, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code,
		e.rp("todo-grande", "", tgRedirect, appScopes...), rp.WithCodeVerifier(verifier))
	if err != nil {
		t.Fatalf("CodeExchange: %v", err)
	}

	q := url.Values{"id_token_hint": {mt.IDToken}, "post_logout_redirect_uri": {"https://money.kyosifov.com/login"}}
	r := b.get(e.issuer + "/end_session?" + q.Encode())
	if r.status != http.StatusFound || r.header.Get("Location") != "https://money.kyosifov.com/login" {
		t.Fatalf("end_session: %d %q %s", r.status, r.header.Get("Location"), r.body)
	}
	deleted := false
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == "auth_session" && c.MaxAge < 0 {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("end_session did not delete the auth_session cookie")
	}

	if _, err := refresh(e, "money-tracker", mtRedirect, mt.RefreshToken); err == nil {
		t.Fatal("money-tracker refresh token passed after logout")
	}
	if _, err := refresh(e, "todo-grande", tgRedirect, tg.RefreshToken); err == nil {
		t.Fatal("todo-grande refresh token passed after logout")
	}
	_, challenge = pkce()
	r = b.get(e.authorizeURL(authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: "openid email", challenge: challenge}))
	if !isLoginForm(r) {
		t.Fatalf("/authorize after logout: %d %s, want the login form", r.status, r.url)
	}
}

func TestMyPlayerConfidential(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("player@example.com")
	code := e.browser().login(u, authorizeParams{clientID: "my-player", redirectURI: mpRedirect, scope: "openid email"})

	_, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code,
		e.rp("my-player", "wrong-secret", mpRedirect, "openid", "email"))
	if err == nil {
		t.Fatal("exchange with a wrong secret passed")
	}
	tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](context.Background(), code,
		e.rp("my-player", myPlayerSecret, mpRedirect, "openid", "email"))
	if err != nil {
		t.Fatalf("CodeExchange: %v", err)
	}
	if tokens.IDTokenClaims.Email != u.email {
		t.Fatalf("ID token email = %q, want %q", tokens.IDTokenClaims.Email, u.email)
	}
	for _, aud := range []string{"mt-api", "tg-api"} {
		if _, _, ok := e.verify(aud, tokens.AccessToken); ok {
			t.Fatalf("my-player access token passed the %s verifier", aud)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("rotation@example.com")
	before := e.loginApp(e.browser(), u, "money-tracker", mtRedirect)

	// Same keys and database, other active key. The new server has another
	// port, so the verifier keeps the old issuer and uses the new JWKS.
	rotated := e.startServer(e.keys.kids[1])
	v, err := authverify.New(authverify.Config{Issuer: e.issuer, JWKSURL: rotated.URL + "/keys", Audience: "mt-api"})
	if err != nil {
		t.Fatal(err)
	}
	passed := false
	h := v.RequireUser(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+before.AccessToken)
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !passed {
		t.Fatal("token signed before the key change did not pass")
	}
}

// An attacker makes an auth request and gets a victim with an SSO session to
// open its login page. The attacker must not get a code for the victim.
func TestCallbackNeedsSameBrowser(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("victim@example.com")
	victim := e.browser()
	_, challenge := pkce()
	params := authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: "openid email offline_access", challenge: challenge}
	victim.login(u, params)

	attacker := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := attacker.Get(e.authorizeURL(params))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	id := loc.Query().Get("authRequestID")
	if id == "" {
		t.Fatalf("no authRequestID in %s", loc)
	}

	victim.get(e.issuer + "/login?authRequestID=" + url.QueryEscape(id))

	resp, err = attacker.Get(e.issuer + "/authorize/callback?id=" + url.QueryEscape(id))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if code := resp.Header.Get("Location"); strings.Contains(code, "code=") {
		t.Fatalf("attacker got a code: %s", code)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("callback error CSP = %q, want frame-ancestors 'none'", csp)
	}
}

// The op form_post page submits itself with an inline script, so the
// callback must not send the CSP on it.
func TestCallbackFormPostHasNoCSP(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("formpost@example.com")
	b := e.browser()
	_, challenge := pkce()
	r := b.get(e.authorizeURL(authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: strings.Join(appScopes, " "), challenge: challenge}) + "&response_mode=form_post")
	if !isLoginForm(r) {
		t.Fatalf("/authorize did not show the login form: %d %s", r.status, r.url)
	}
	id := r.url.Query().Get("authRequestID")
	r = b.post("/login", url.Values{"authRequestID": {id}, "email": {u.email}, "password": {testPassword}})
	code, err := totp.GenerateCode(u.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r = b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {code}})
	if r.url.Path != "/authorize/callback" || !strings.Contains(r.body, "document.forms[0].submit()") {
		t.Fatalf("no form_post page: %d %s", r.status, r.url)
	}
	if csp := r.header.Get("Content-Security-Policy"); csp != "" {
		t.Errorf("form_post CSP = %q, want none", csp)
	}
	// Only origin keeps the Origin header on a POST from https to an http app.
	if rp := r.header.Get("Referrer-Policy"); rp != "origin" {
		t.Errorf("form_post Referrer-Policy = %q, want origin", rp)
	}
}

func TestLoginPageHasCSP(t *testing.T) {
	e := newEnv(t)
	_, challenge := pkce()
	r := e.browser().get(e.authorizeURL(authorizeParams{clientID: "money-tracker", redirectURI: mtRedirect,
		scope: strings.Join(appScopes, " "), challenge: challenge}))
	if !isLoginForm(r) {
		t.Fatalf("/authorize did not show the login form: %d %s", r.status, r.url)
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("/login CSP = %q, want frame-ancestors 'none'", csp)
	}

	resp, err := http.Get(e.issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "" {
		t.Fatalf("discovery CSP = %q, want none", csp)
	}
}

func TestAccountFlow(t *testing.T) {
	e := newEnv(t)
	u := e.addUser("account@example.com")
	b := e.browser()

	r := b.get(e.issuer + "/account")
	if !isLoginForm(r) {
		t.Fatalf("GET /account did not lead to the login form: %d %s", r.status, r.url)
	}
	id := r.url.Query().Get("authRequestID")
	r = b.post("/login", url.Values{"authRequestID": {id}, "email": {u.email}, "password": {testPassword}})
	if r.url.Path != "/login/totp" {
		t.Fatalf("after password: %d %s", r.status, r.url)
	}
	code, err := totp.GenerateCode(u.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r = b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {code}})
	if r.status != http.StatusOK || r.url.Path != "/account" || !strings.Contains(r.body, "This browser") {
		t.Fatalf("after login: %d %s, want the sessions page\n%s", r.status, r.url, r.body)
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("/account CSP = %q, want frame-ancestors 'none'", csp)
	}
}
