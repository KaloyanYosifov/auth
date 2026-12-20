package login

import (
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/authdb"
	"github.com/KaloyanYosifov/auth/internal/clients"
	"github.com/KaloyanYosifov/auth/internal/metrics"
	"github.com/KaloyanYosifov/auth/internal/oidcstore"
	"github.com/KaloyanYosifov/auth/internal/users"
	"github.com/KaloyanYosifov/auth/pgtest"
	"github.com/KaloyanYosifov/auth/ratelimit"
	"github.com/KaloyanYosifov/auth/secretbox"
)

const (
	testIssuer   = "https://auth.example.test"
	testPassword = "correct horse battery"
	redirectURI  = "https://money.kyosifov.com/auth/callback"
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

type env struct {
	pool    *pgxpool.Pool
	store   *oidcstore.Store
	users   *users.Store
	refresh *auth.RefreshStore
	handler *Handler
	srv     *httptest.Server
	now     time.Time
	totpKey []byte
}

func newEnv(t *testing.T, totpDisabled bool) *env {
	t.Helper()
	pool := pgtest.StartPostgres(t, pgtest.Options{Migrate: authdb.Migrate})

	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(clientsFile), 0o600); err != nil {
		t.Fatalf("write clients file: %v", err)
	}
	registry, err := clients.Load(path, func(string) string { return "" })
	if err != nil {
		t.Fatalf("load clients: %v", err)
	}

	e := &env{pool: pool, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), totpKey: make([]byte, 32)}
	if _, err := rand.Read(e.totpKey); err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return e.now }
	e.store = oidcstore.New(pool, registry, nil, clock)
	e.users = users.NewStore(pool)
	e.users.Now = clock
	e.refresh = auth.NewRefreshStore(pool)
	e.refresh.Now = clock
	lockout := auth.NewLockout(pool)
	lockout.Now = clock

	e.handler = New(Deps{
		Pool:         pool,
		Users:        e.users,
		Refresh:      e.refresh,
		Lockout:      lockout,
		Limiter:      ratelimit.NewIPLimiter(),
		ClientIP:     func(*http.Request) netip.Addr { return netip.MustParseAddr("203.0.113.1") },
		TOTPKey:      e.totpKey,
		TOTPDisabled: totpDisabled,
		CookieSecure: true,
		Issuer:       testIssuer,
		Callback:     func(_ context.Context, id string) string { return "/callback?id=" + id },
		Now:          clock,
	})
	mux := http.NewServeMux()
	e.handler.Register(mux)
	// The fake op callback answers 200 when RequireBrowser lets it through.
	mux.Handle("GET /callback", e.handler.RequireBrowser(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("callback"))
	})))
	// TLS, so that the cookie jar sends the Secure cookie.
	e.srv = httptest.NewTLSServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

type testUser struct {
	id, email, secret string
}

// addUser adds a user with testPassword and TOTP set up.
func (e *env) addUser(t *testing.T, email string) testUser {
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

func (e *env) newRequest(t *testing.T, prompt ...string) string {
	t.Helper()
	return e.createRequest(t, prompt, nil)
}

func (e *env) newRequestMaxAge(t *testing.T, maxAge uint) string {
	t.Helper()
	return e.createRequest(t, nil, &maxAge)
}

func (e *env) createRequest(t *testing.T, prompt []string, maxAge *uint) string {
	t.Helper()
	req, err := e.store.CreateAuthRequest(context.Background(), &oidc.AuthRequest{
		MaxAge:              maxAge,
		Scopes:              []string{"openid", "email"},
		ResponseType:        oidc.ResponseTypeCode,
		ClientID:            "money-tracker",
		RedirectURI:         redirectURI,
		State:               "state-1",
		CodeChallenge:       "challenge-1",
		CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		Prompt:              prompt,
	}, "")
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	return req.GetID()
}

func (e *env) code(t *testing.T, secret string) string {
	t.Helper()
	c, err := totp.GenerateCode(secret, e.now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *env) requestDone(t *testing.T, id string) bool {
	t.Helper()
	var done bool
	if err := e.pool.QueryRow(context.Background(),
		`SELECT done FROM auth_requests WHERE id = $1`, id).Scan(&done); err != nil {
		t.Fatalf("read auth request: %v", err)
	}
	return done
}

// browser is an HTTP client with a cookie jar that does not follow redirects.
type browser struct {
	t *testing.T
	e *env
	c *http.Client
}

func (e *env) browser(t *testing.T) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{t: t, e: e, c: &http.Client{
		Transport:     e.srv.Client().Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type response struct {
	status  int
	header  http.Header
	cookies []*http.Cookie
	body    string
}

func (b *browser) do(req *http.Request) response {
	b.t.Helper()
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, cookies: resp.Cookies(), body: string(body)}
}

func (b *browser) get(path string) response {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodGet, b.e.srv.URL+path, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return b.do(req)
}

func (b *browser) postFrom(origin, path string, form url.Values) response {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.e.srv.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	return b.do(req)
}

func (b *browser) post(path string, form url.Values) response {
	b.t.Helper()
	return b.postFrom(testIssuer, path, form)
}

func (b *browser) password(id, email, password string) response {
	b.t.Helper()
	return b.post("/login", url.Values{"authRequestID": {id}, "email": {email}, "password": {password}})
}

func assertCallback(t *testing.T, r response, id string) {
	t.Helper()
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/callback?id="+id {
		t.Fatalf("status = %d, location = %q, want redirect to the callback\n%s",
			r.status, r.header.Get("Location"), r.body)
	}
}

func assertTOTPRedirect(t *testing.T, r response, id string) {
	t.Helper()
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/login/totp?authRequestID="+id {
		t.Fatalf("status = %d, location = %q, want redirect to the TOTP page\n%s",
			r.status, r.header.Get("Location"), r.body)
	}
}

func TestLoginPasswordThenTOTP(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	id := e.newRequest(t)

	if r := b.get("/login?authRequestID=" + id); r.status != http.StatusOK || !strings.Contains(r.body, `name="password"`) {
		t.Fatalf("GET /login: status = %d, body has no form\n%s", r.status, r.body)
	}
	assertTOTPRedirect(t, b.password(id, u.email, testPassword), id)
	if r := b.get("/login/totp?authRequestID=" + id); r.status != http.StatusOK || !strings.Contains(r.body, "/login/recovery") {
		t.Fatalf("GET /login/totp: status = %d, no recovery link\n%s", r.status, r.body)
	}

	r := b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {e.code(t, u.secret)}})
	assertCallback(t, r, id)
	if !e.requestDone(t, id) {
		t.Error("auth request is not done")
	}
	var cookie *http.Cookie
	for _, c := range r.cookies {
		if c.Name == "auth_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no auth_session cookie")
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Domain != "" || cookie.Path != "/" {
		t.Errorf("cookie flags: HttpOnly=%v Secure=%v SameSite=%v Domain=%q Path=%q",
			cookie.HttpOnly, cookie.Secure, cookie.SameSite, cookie.Domain, cookie.Path)
	}

	var userID, sessionID string
	if err := e.pool.QueryRow(context.Background(),
		`SELECT user_id::text, auth_session_id::text FROM auth_requests WHERE id = $1`, id).
		Scan(&userID, &sessionID); err != nil {
		t.Fatal(err)
	}
	if userID != u.id || !strings.HasPrefix(cookie.Value, sessionID+".") {
		t.Errorf("user_id = %s, auth_session_id = %s, cookie = %s", userID, sessionID, cookie.Value)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	id := e.newRequest(t)

	r := e.browser(t).password(id, u.email, "wrong password!")
	if r.status != http.StatusUnauthorized || !strings.Contains(r.body, msgInvalidCredentials) {
		t.Fatalf("status = %d, body:\n%s", r.status, r.body)
	}
	var failed int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT failed_logins FROM users WHERE id = $1`, u.id).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if failed != 1 {
		t.Errorf("failed_logins = %d, want 1", failed)
	}
}

func TestLoginUnknownEmail(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	id := e.newRequest(t)

	wrong := b.password(id, u.email, "wrong password!")
	unknown := b.password(id, "nobody@example.com", "wrong password!")
	if unknown.status != wrong.status || !strings.Contains(unknown.body, msgInvalidCredentials) {
		t.Fatalf("unknown email: status = %d, wrong password: status = %d\n%s", unknown.status, wrong.status, unknown.body)
	}
}

func TestLoginLocked(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	id := e.newRequest(t)

	for range auth.MaxFailedLogins {
		b.password(id, u.email, "wrong password!")
	}
	r := b.password(id, u.email, testPassword)
	if !strings.Contains(r.body, msgLocked) {
		t.Fatalf("status = %d, body has no locked message\n%s", r.status, r.body)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}

func TestLoginCounters(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	badBefore := metrics.Logins.Value("bad_credentials")
	okBefore := metrics.Logins.Value("ok")

	b.password(e.newRequest(t), u.email, "not-the-password")
	if got := metrics.Logins.Value("bad_credentials"); got != badBefore+1 {
		t.Errorf("bad_credentials = %d, want %d", got, badBefore+1)
	}
	b.login(u)
	if got := metrics.Logins.Value("ok"); got != okBefore+1 {
		t.Errorf("ok = %d, want %d", got, okBefore+1)
	}
}

func TestTOTPWithoutPassword(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	id := e.newRequest(t)

	r := e.browser(t).post("/login/totp", url.Values{"authRequestID": {id}, "code": {e.code(t, u.secret)}})
	if r.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", r.status)
	}
}

func TestTOTPPendingExpired(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	id := e.newRequest(t)

	assertTOTPRedirect(t, b.password(id, u.email, testPassword), id)
	e.now = e.now.Add(6 * time.Minute)
	r := b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {e.code(t, u.secret)}})
	if r.status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", r.status)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}

func TestRecoveryCode(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	codes, hashes, err := auth.GenerateRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hashes {
		if _, err := e.pool.Exec(context.Background(),
			`INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, u.id, h); err != nil {
			t.Fatal(err)
		}
	}

	b := e.browser(t)
	id := e.newRequest(t)
	assertTOTPRedirect(t, b.password(id, u.email, testPassword), id)
	if r := b.get("/login/recovery?authRequestID=" + id); r.status != http.StatusOK {
		t.Fatalf("GET /login/recovery: status = %d", r.status)
	}
	assertCallback(t, b.post("/login/recovery", url.Values{"authRequestID": {id}, "recovery_code": {codes[0]}}), id)

	b2 := e.browser(t)
	id2 := e.newRequest(t)
	assertTOTPRedirect(t, b2.password(id2, u.email, testPassword), id2)
	r := b2.post("/login/recovery", url.Values{"authRequestID": {id2}, "recovery_code": {codes[0]}})
	if r.status != http.StatusUnauthorized || !strings.Contains(r.body, msgInvalidCode) {
		t.Fatalf("second use: status = %d\n%s", r.status, r.body)
	}
	if e.requestDone(t, id2) {
		t.Error("second auth request is done")
	}
}

// login runs the password and TOTP steps for a new auth request.
func (b *browser) login(u testUser) string {
	b.t.Helper()
	id := b.e.newRequest(b.t)
	assertTOTPRedirect(b.t, b.password(id, u.email, testPassword), id)
	assertCallback(b.t, b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {b.e.code(b.t, u.secret)}}), id)
	return id
}

func TestSSOSkipsLogin(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	first := b.login(u)

	id := e.newRequest(t)
	r := b.get("/login?authRequestID=" + id)
	assertCallback(t, r, id)
	if strings.Contains(r.body, `name="password"`) {
		t.Error("response has the login form")
	}
	if !e.requestDone(t, id) {
		t.Error("auth request is not done")
	}
	var s1, s2 string
	if err := e.pool.QueryRow(context.Background(),
		`SELECT (SELECT auth_session_id::text FROM auth_requests WHERE id = $1),
		        (SELECT auth_session_id::text FROM auth_requests WHERE id = $2)`, first, id).Scan(&s1, &s2); err != nil {
		t.Fatal(err)
	}
	if s1 != s2 {
		t.Errorf("auth sessions differ: %s and %s", s1, s2)
	}
}

func TestPromptNone(t *testing.T) {
	e := newEnv(t, false)
	id := e.newRequest(t, oidc.PromptNone)

	r := e.browser(t).get("/login?authRequestID=" + id)
	if r.status != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", r.status)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	loc.RawQuery = ""
	if loc.String() != redirectURI || q.Get("error") != "login_required" || q.Get("state") != "state-1" {
		t.Errorf("location = %s", r.header.Get("Location"))
	}
}

func TestRevokedSessionShowsLogin(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	first := b.login(u)

	var sessionID string
	if err := e.pool.QueryRow(context.Background(),
		`SELECT auth_session_id::text FROM auth_requests WHERE id = $1`, first).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	if err := e.refresh.RevokeAuthSession(context.Background(), sessionID); err != nil {
		t.Fatal(err)
	}

	id := e.newRequest(t)
	r := b.get("/login?authRequestID=" + id)
	if r.status != http.StatusOK || !strings.Contains(r.body, `name="password"`) {
		t.Fatalf("status = %d, no login form\n%s", r.status, r.body)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}

func (e *env) authTime(t *testing.T, id string) time.Time {
	t.Helper()
	var at time.Time
	if err := e.pool.QueryRow(context.Background(),
		`SELECT auth_time FROM auth_requests WHERE id = $1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestPromptLoginShowsLogin(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	b.login(u)

	e.now = e.now.Add(time.Hour)
	id := e.newRequest(t, oidc.PromptLogin)
	r := b.get("/login?authRequestID=" + id)
	if r.status != http.StatusOK || !strings.Contains(r.body, `name="password"`) {
		t.Fatalf("status = %d, no login form\n%s", r.status, r.body)
	}
	if e.requestDone(t, id) {
		t.Fatal("auth request is done")
	}

	assertTOTPRedirect(t, b.password(id, u.email, testPassword), id)
	assertCallback(t, b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {e.code(t, u.secret)}}), id)
	if got := e.authTime(t, id); !got.Equal(e.now) {
		t.Errorf("auth_time = %v, want %v", got, e.now)
	}
}

func TestMaxAge(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	first := b.login(u)
	loginTime := e.now

	e.now = e.now.Add(10 * time.Minute)
	id := e.newRequestMaxAge(t, 3600)
	assertCallback(t, b.get("/login?authRequestID="+id), id)
	if got := e.authTime(t, id); !got.Equal(loginTime) {
		t.Errorf("auth_time = %v, want %v", got, loginTime)
	}

	id = e.newRequestMaxAge(t, 300)
	r := b.get("/login?authRequestID=" + id)
	if r.status != http.StatusOK || !strings.Contains(r.body, `name="password"`) {
		t.Fatalf("status = %d, no login form\n%s", r.status, r.body)
	}
	assertTOTPRedirect(t, b.password(id, u.email, testPassword), id)
	assertCallback(t, b.post("/login/totp", url.Values{"authRequestID": {id}, "code": {e.code(t, u.secret)}}), id)

	// The new login counts for the next request.
	id2 := e.newRequestMaxAge(t, 300)
	assertCallback(t, b.get("/login?authRequestID="+id2), id2)
	if got := e.authTime(t, id2); !got.Equal(e.now) {
		t.Errorf("auth_time = %v, want %v", got, e.now)
	}
	var s1, s2 string
	if err := e.pool.QueryRow(context.Background(),
		`SELECT (SELECT auth_session_id::text FROM auth_requests WHERE id = $1),
		        (SELECT auth_session_id::text FROM auth_requests WHERE id = $2)`, first, id2).Scan(&s1, &s2); err != nil {
		t.Fatal(err)
	}
	if s1 != s2 {
		t.Errorf("auth sessions differ: %s and %s", s1, s2)
	}
}

func TestOriginCheck(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	id := e.newRequest(t)

	form := url.Values{"authRequestID": {id}, "email": {u.email}, "password": {testPassword}}
	for _, path := range []string{"/login", "/login/totp", "/login/recovery", "/invite", "/invite/confirm"} {
		if r := b.postFrom("https://evil.example", path, form); r.status != http.StatusForbidden {
			t.Errorf("POST %s: status = %d, want 403", path, r.status)
		}
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, false)
	b := e.browser(t)
	id := e.newRequest(t)

	for i := range ratelimit.LoginAttemptsPerMinute {
		if r := b.password(id, "nobody@example.com", "wrong password!"); r.status == http.StatusTooManyRequests {
			t.Fatalf("POST %d: status 429", i+1)
		}
	}
	if r := b.password(id, "nobody@example.com", "wrong password!"); r.status != http.StatusTooManyRequests {
		t.Fatalf("POST %d: status = %d, want 429", ratelimit.LoginAttemptsPerMinute+1, r.status)
	}
}

var secretRE = regexp.MustCompile(`<code id="secret">([A-Z2-7]+)</code>`)

func TestInviteFlow(t *testing.T) {
	e := newEnv(t, false)
	token, err := e.users.CreateInvite(context.Background(), "new@example.com", "user")
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser(t)

	if r := b.get("/invite?token=" + url.QueryEscape(token)); r.status != http.StatusOK || !strings.Contains(r.body, `name="password"`) {
		t.Fatalf("GET /invite: status = %d\n%s", r.status, r.body)
	}
	r := b.post("/invite", url.Values{"token": {token}, "password": {testPassword}})
	m := secretRE.FindStringSubmatch(r.body)
	if r.status != http.StatusOK || m == nil || !strings.Contains(r.body, "otpauth://totp/") {
		t.Fatalf("POST /invite: status = %d, no secret\n%s", r.status, r.body)
	}

	r = b.post("/invite/confirm", url.Values{"token": {token}, "code": {e.code(t, m[1])}})
	if r.status != http.StatusOK {
		t.Fatalf("POST /invite/confirm: status = %d\n%s", r.status, r.body)
	}
	codes := regexp.MustCompile(`<li><code>([0-9a-z]{5}-[0-9a-z]{5})</code></li>`).FindAllString(r.body, -1)
	if len(codes) != 10 {
		t.Errorf("page shows %d recovery codes, want 10\n%s", len(codes), r.body)
	}
	var enabled bool
	if err := e.pool.QueryRow(context.Background(),
		`SELECT totp_enabled FROM users WHERE email = 'new@example.com'`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Error("totp_enabled is false")
	}
}

func TestTOTPDisabled(t *testing.T) {
	e := newEnv(t, true)
	u := e.addUser(t, "a@example.com")
	id := e.newRequest(t)

	assertCallback(t, e.browser(t).password(id, u.email, testPassword), id)
	if !e.requestDone(t, id) {
		t.Error("auth request is not done")
	}
}

// An auth request that a victim finishes with the SSO cookie gives no code to
// the browser that made the request.
func TestCallbackOnlyFromSameBrowser(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	victim := e.browser(t)
	victim.login(u)

	id := e.newRequest(t)
	assertCallback(t, victim.get("/login?authRequestID="+id), id)

	if r := e.browser(t).get("/callback?id=" + id); r.status != http.StatusBadRequest {
		t.Errorf("callback from another browser: status = %d, want 400", r.status)
	}
	if r := victim.get("/callback?id=" + id); r.status != http.StatusOK || r.body != "callback" {
		t.Errorf("callback from the same browser: status = %d, body = %q", r.status, r.body)
	}
}

// The first browser that opens the login page owns the auth request.
func TestRequestBoundToFirstBrowser(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	victim := e.browser(t)
	victim.login(u)

	id := e.newRequest(t)
	if r := e.browser(t).get("/login?authRequestID=" + id); r.status != http.StatusOK {
		t.Fatalf("first browser: status = %d", r.status)
	}
	if r := victim.get("/login?authRequestID=" + id); r.status != http.StatusBadRequest {
		t.Errorf("GET /login from a second browser: status = %d, want 400", r.status)
	}
	if r := victim.password(id, u.email, testPassword); r.status != http.StatusBadRequest {
		t.Errorf("POST /login from a second browser: status = %d, want 400", r.status)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}

func (e *env) sessionOf(t *testing.T, requestID string) string {
	t.Helper()
	var id string
	if err := e.pool.QueryRow(context.Background(),
		`SELECT auth_session_id::text FROM auth_requests WHERE id = $1`, requestID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMaxAgeZeroAsksForLogin(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	b.login(u)

	id := e.newRequestMaxAge(t, 0)
	r := b.get("/login?authRequestID=" + id)
	if r.status != http.StatusOK || !strings.Contains(r.body, `name="password"`) {
		t.Fatalf("status = %d, no login form\n%s", r.status, r.body)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}

// promptNoneLocation opens the login page with prompt=none and no session,
// and returns the redirect location.
func (e *env) promptNoneLocation(t *testing.T, responseMode oidc.ResponseMode) *url.URL {
	t.Helper()
	req, err := e.store.CreateAuthRequest(context.Background(), &oidc.AuthRequest{
		Scopes:              []string{"openid", "email"},
		ResponseType:        oidc.ResponseTypeCode,
		ResponseMode:        responseMode,
		ClientID:            "money-tracker",
		RedirectURI:         redirectURI,
		State:               "state-1",
		CodeChallenge:       "challenge-1",
		CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		Prompt:              []string{oidc.PromptNone},
	}, "")
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}
	r := e.browser(t).get("/login?authRequestID=" + req.GetID())
	if r.status != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", r.status)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func assertLoginRequired(t *testing.T, v url.Values) {
	t.Helper()
	if v.Get("error") != "login_required" || v.Get("state") != "state-1" || v.Get("iss") != testIssuer {
		t.Errorf("values = %v, want error, state and iss", v)
	}
}

func TestLoginRequiredFragment(t *testing.T) {
	e := newEnv(t, false)
	loc := e.promptNoneLocation(t, oidc.ResponseModeFragment)
	if loc.RawQuery != "" {
		t.Errorf("query = %q, want none", loc.RawQuery)
	}
	// A browser gives the client the raw fragment, so decode it only once.
	v, err := url.ParseQuery(loc.EscapedFragment())
	if err != nil {
		t.Fatal(err)
	}
	assertLoginRequired(t, v)
}

func TestLoginRequiredQueryHasIss(t *testing.T) {
	e := newEnv(t, false)
	loc := e.promptNoneLocation(t, "")
	if loc.Fragment != "" {
		t.Errorf("fragment = %q, want none", loc.Fragment)
	}
	assertLoginRequired(t, loc.Query())
}

func TestOtherUserLoginRevokesOldSession(t *testing.T) {
	e := newEnv(t, false)
	a := e.addUser(t, "a@example.com")
	bUser := e.addUser(t, "b@example.com")
	br := e.browser(t)
	oldSession := e.sessionOf(t, br.login(a))
	if _, err := e.refresh.Create(context.Background(), a.id, "money-tracker", oldSession,
		[]string{"openid"}, []string{"money-tracker"}, e.now); err != nil {
		t.Fatal(err)
	}

	id := e.newRequest(t)
	assertTOTPRedirect(t, br.password(id, bUser.email, testPassword), id)
	r := br.post("/login/totp", url.Values{"authRequestID": {id}, "code": {e.code(t, bUser.secret)}})
	assertCallback(t, r, id)

	newSession := e.sessionOf(t, id)
	if newSession == oldSession {
		t.Fatal("user B got the session of user A")
	}
	var cookie string
	for _, c := range r.cookies {
		if c.Name == "auth_session" {
			cookie = c.Value
		}
	}
	if !strings.HasPrefix(cookie, newSession+".") {
		t.Errorf("cookie = %q, want the session %s", cookie, newSession)
	}
	var revoked bool
	var liveTokens int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT (SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id = $1),
		        (SELECT count(*) FROM refresh_tokens WHERE auth_session_id = $1 AND revoked_at IS NULL)`,
		oldSession).Scan(&revoked, &liveTokens); err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("the session of user A is not revoked")
	}
	if liveTokens != 1 {
		t.Errorf("user A has %d refresh tokens that are not revoked, want 1", liveTokens)
	}
}

func (e *env) disable(t *testing.T, userID string) {
	t.Helper()
	if _, err := e.pool.Exec(context.Background(),
		`UPDATE users SET disabled_at = $2 WHERE id = $1`, userID, e.now); err != nil {
		t.Fatal(err)
	}
}

func TestDisabledUserCannotFinishLogin(t *testing.T) {
	e := newEnv(t, true)
	u := e.addUser(t, "a@example.com")
	e.disable(t, u.id)
	id := e.newRequest(t)

	r := e.browser(t).password(id, u.email, testPassword)
	if r.status != http.StatusForbidden || !strings.Contains(r.body, msgDisabled) {
		t.Fatalf("status = %d, want 403 with the disabled message\n%s", r.status, r.body)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}

func TestDisabledUserSSOStops(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	b.login(u)
	e.disable(t, u.id)

	id := e.newRequest(t)
	r := b.get("/login?authRequestID=" + id)
	if r.status != http.StatusForbidden || !strings.Contains(r.body, msgDisabled) {
		t.Fatalf("status = %d, want 403 with the disabled message\n%s", r.status, r.body)
	}
	if e.requestDone(t, id) {
		t.Error("auth request is done")
	}
}
