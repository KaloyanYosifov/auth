package login

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// postUA is post with a User-Agent header.
func (b *browser) postUA(path, userAgent string, form url.Values) response {
	b.t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.e.srv.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", testIssuer)
	req.Header.Set("User-Agent", userAgent)
	return b.do(req)
}

type sessionRow struct {
	userAgent           string
	startedAt, lastSeen time.Time
	expiresAt           time.Time
	revoked             bool
}

func (e *env) insertSession(t *testing.T, userID string, s sessionRow) string {
	t.Helper()
	id := uuid.NewString()
	var revokedAt *time.Time
	if s.revoked {
		revokedAt = &e.now
	}
	_, err := e.pool.Exec(context.Background(),
		`INSERT INTO auth_sessions (id, user_id, secret_hash, user_agent, started_at, created_at, last_seen_at, expires_at, revoked_at)
		 VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8)`,
		id, userID, hashSecret(id), s.userAgent, s.startedAt, s.lastSeen, s.expiresAt, revokedAt)
	if err != nil {
		t.Fatalf("insert auth session: %v", err)
	}
	return id
}

func (e *env) sessionRevoked(t *testing.T, id string) bool {
	t.Helper()
	var revoked bool
	if err := e.pool.QueryRow(context.Background(),
		`SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id = $1`, id).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

func (e *env) liveTokens(t *testing.T, sessionID string) int {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM refresh_tokens WHERE auth_session_id = $1 AND revoked_at IS NULL`, sessionID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) addToken(t *testing.T, userID, clientID, sessionID string) {
	t.Helper()
	if _, err := e.refresh.Create(context.Background(), userID, clientID, sessionID,
		[]string{"openid"}, []string{}, e.now); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}
}

func TestCreateSessionKeepsUserAgent(t *testing.T) {
	e := newEnv(t, true)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	started := e.now

	id := e.newRequest(t)
	b.get("/login?authRequestID=" + id)
	form := url.Values{"authRequestID": {id}, "email": {u.email}, "password": {testPassword}}
	assertCallback(t, b.postUA("/login", "TestBrowser/1.0", form), id)
	sessionID := e.sessionOf(t, id)

	var (
		userAgent          string
		startedAt, created time.Time
	)
	read := func() {
		t.Helper()
		if err := e.pool.QueryRow(context.Background(),
			`SELECT user_agent, started_at, created_at FROM auth_sessions WHERE id = $1`, sessionID).
			Scan(&userAgent, &startedAt, &created); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if userAgent != "TestBrowser/1.0" {
		t.Errorf("user_agent = %q, want TestBrowser/1.0", userAgent)
	}
	if !startedAt.Equal(started) {
		t.Errorf("started_at = %v, want %v", startedAt, started)
	}

	e.now = e.now.Add(time.Hour)
	id = e.newRequest(t, oidc.PromptLogin)
	b.get("/login?authRequestID=" + id)
	form.Set("authRequestID", id)
	assertCallback(t, b.postUA("/login", "TestBrowser/1.0", form), id)
	if got := e.sessionOf(t, id); got != sessionID {
		t.Fatalf("second login made session %s, want %s", got, sessionID)
	}
	read()
	if !created.Equal(e.now) {
		t.Errorf("created_at = %v, want %v", created, e.now)
	}
	if !startedAt.Equal(started) {
		t.Errorf("started_at = %v after a second login, want %v", startedAt, started)
	}

	long := strings.Repeat("x", 300)
	other := e.browser(t)
	id = e.newRequest(t)
	other.get("/login?authRequestID=" + id)
	form.Set("authRequestID", id)
	assertCallback(t, other.postUA("/login", long, form), id)
	if err := e.pool.QueryRow(context.Background(),
		`SELECT user_agent FROM auth_sessions WHERE id = $1`, e.sessionOf(t, id)).Scan(&userAgent); err != nil {
		t.Fatal(err)
	}
	if userAgent != long[:255] {
		t.Errorf("user_agent has %d bytes, want 255", len(userAgent))
	}
}

// accountLogin is the state and the verifier of the account_login cookie.
type accountLogin struct {
	state, verifier string
}

// startAccount calls GET /account without a session and returns the
// response and the cookie value.
func (b *browser) startAccount() (response, accountLogin) {
	b.t.Helper()
	r := b.get("/account")
	for _, c := range r.cookies {
		if c.Name == "account_login" {
			state, verifier, _ := strings.Cut(c.Value, ".")
			return r, accountLogin{state: state, verifier: verifier}
		}
	}
	b.t.Fatalf("GET /account set no account_login cookie: %d %v", r.status, r.header)
	return r, accountLogin{}
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestAccountWithoutSessionStartsLogin(t *testing.T) {
	e := newEnv(t, false)
	r, login := e.browser(t).startAccount()
	if r.status != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", r.status)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if loc.Path != "/authorize" || q.Get("client_id") != "account" ||
		q.Get("redirect_uri") != testIssuer+"/account/callback" ||
		q.Get("response_type") != "code" || q.Get("scope") != "openid" {
		t.Errorf("location = %s", loc)
	}
	if q.Get("state") == "" || q.Get("state") != login.state {
		t.Errorf("state = %q, cookie state = %q", q.Get("state"), login.state)
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != s256(login.verifier) {
		t.Errorf("code_challenge = %q (%s), want the S256 of the cookie verifier",
			q.Get("code_challenge"), q.Get("code_challenge_method"))
	}
	for _, c := range r.cookies {
		if c.Name == "account_login" && (c.Path != "/account" || !c.HttpOnly || c.MaxAge != 600) {
			t.Errorf("cookie: Path=%q HttpOnly=%v MaxAge=%d", c.Path, c.HttpOnly, c.MaxAge)
		}
	}
}

// insertCodeRequest inserts a done auth request with the code and returns its ID.
func (e *env) insertCodeRequest(t *testing.T, clientID, code, challenge string) string {
	t.Helper()
	id := uuid.NewString()
	sum := sha256.Sum256([]byte(code))
	_, err := e.pool.Exec(context.Background(),
		`INSERT INTO auth_requests (id, client_id, redirect_uri, scopes, response_type,
		                            code_challenge, code_challenge_method, done, code_hash, expires_at)
		 VALUES ($1, $2, $3, '{openid}', 'code', $4, 'S256', true, $5, $6)`,
		id, clientID, testIssuer+"/account/callback", challenge, sum[:], e.now.Add(time.Minute))
	if err != nil {
		t.Fatalf("insert auth request: %v", err)
	}
	return id
}

func (e *env) requestExists(t *testing.T, id string) bool {
	t.Helper()
	var n int
	if err := e.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM auth_requests WHERE id = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

func callbackPath(code, state string) string {
	return "/account/callback?" + url.Values{"code": {code}, "state": {state}}.Encode()
}

func TestAccountCallback(t *testing.T) {
	e := newEnv(t, false)
	b := e.browser(t)
	_, login := b.startAccount()
	id := e.insertCodeRequest(t, "account", "code-1", s256(login.verifier))

	r := b.get(callbackPath("code-1", login.state))
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/account" {
		t.Fatalf("status = %d, location = %q, want 303 to /account\n%s", r.status, r.header.Get("Location"), r.body)
	}
	if e.requestExists(t, id) {
		t.Error("the auth request was not deleted")
	}
	cleared := false
	for _, c := range r.cookies {
		if c.Name == "account_login" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("the account_login cookie was not cleared")
	}
}

func TestAccountCallbackBadState(t *testing.T) {
	e := newEnv(t, false)
	cases := map[string]func(t *testing.T) (b *browser, path, id string){
		"wrong state": func(t *testing.T) (*browser, string, string) {
			b := e.browser(t)
			_, login := b.startAccount()
			id := e.insertCodeRequest(t, "account", "code-state", s256(login.verifier))
			return b, callbackPath("code-state", "wrong"), id
		},
		"no cookie": func(t *testing.T) (*browser, string, string) {
			_, login := e.browser(t).startAccount()
			id := e.insertCodeRequest(t, "account", "code-cookie", s256(login.verifier))
			return e.browser(t), callbackPath("code-cookie", login.state), id
		},
		"wrong verifier": func(t *testing.T) (*browser, string, string) {
			b := e.browser(t)
			_, login := b.startAccount()
			id := e.insertCodeRequest(t, "account", "code-verifier", s256("another verifier"))
			return b, callbackPath("code-verifier", login.state), id
		},
		"other client": func(t *testing.T) (*browser, string, string) {
			b := e.browser(t)
			_, login := b.startAccount()
			id := e.insertCodeRequest(t, "money-tracker", "code-client", s256(login.verifier))
			return b, callbackPath("code-client", login.state), id
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			b, path, id := setup(t)
			r := b.get(path)
			if r.status != http.StatusBadRequest || !strings.Contains(r.body, msgRequestInvalid) {
				t.Errorf("status = %d, want 400 with the invalid request message\n%s", r.status, r.body)
			}
			if !e.requestExists(t, id) {
				t.Error("the auth request was deleted")
			}
		})
	}
}

func TestAccountListsSessions(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	current := e.sessionOf(t, b.login(u))

	started := time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)
	other := e.insertSession(t, u.id, sessionRow{
		userAgent: "OtherBrowser/2.0",
		startedAt: started,
		lastSeen:  time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC),
		expiresAt: e.now.Add(24 * time.Hour),
	})
	e.addToken(t, u.id, "todo-grande", other)
	e.addToken(t, u.id, "money-tracker", other)
	if _, err := e.pool.Exec(context.Background(),
		`UPDATE refresh_tokens SET last_used_at = $2 WHERE auth_session_id = $1 AND client_id = 'todo-grande'`,
		other, time.Date(2026, 11, 30, 18, 45, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(context.Background(),
		`UPDATE refresh_tokens SET last_used_at = $2 WHERE auth_session_id = $1 AND client_id = 'money-tracker'`,
		other, time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}

	r := b.get("/account")
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200\n%s", r.status, r.body)
	}
	for _, want := range []string{
		"money-tracker", "todo-grande", "OtherBrowser/2.0",
		"2026-11-20 08:30", "2026-11-30 18:45", "This browser", "End all other sessions",
		`value="` + other + `"`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("page has no %q", want)
		}
	}
	if strings.Contains(r.body, `value="`+current+`"`) {
		t.Error("the current session has an End button")
	}
	if n := strings.Count(r.body, `name="session_id"`); n != 1 {
		t.Errorf("%d End buttons, want 1", n)
	}
}

func TestAccountHidesDeadSessions(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	b.login(u)

	day := 24 * time.Hour
	e.insertSession(t, u.id, sessionRow{userAgent: "Revoked/1", startedAt: e.now.Add(-day), lastSeen: e.now.Add(-day),
		expiresAt: e.now.Add(day), revoked: true})
	e.insertSession(t, u.id, sessionRow{userAgent: "Expired/1", startedAt: e.now.Add(-40 * day), lastSeen: e.now.Add(-31 * day),
		expiresAt: e.now.Add(-day)})
	live := e.insertSession(t, u.id, sessionRow{userAgent: "ExpiredLive/1", startedAt: e.now.Add(-40 * day),
		lastSeen: e.now.Add(-31 * day), expiresAt: e.now.Add(-day)})
	e.addToken(t, u.id, "money-tracker", live)

	r := b.get("/account")
	if r.status != http.StatusOK {
		t.Fatalf("status = %d\n%s", r.status, r.body)
	}
	if !strings.Contains(r.body, "ExpiredLive/1") {
		t.Error("the expired session with a live token is not on the page")
	}
	for _, dead := range []string{"Revoked/1", "Expired/1"} {
		if strings.Contains(r.body, dead) {
			t.Errorf("the page shows %q", dead)
		}
	}
}

func TestAccountEndSession(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	current := e.sessionOf(t, b.login(u))
	row := sessionRow{startedAt: e.now, lastSeen: e.now, expiresAt: e.now.Add(time.Hour)}
	other := e.insertSession(t, u.id, row)
	e.addToken(t, u.id, "money-tracker", other)
	bob := e.addUser(t, "b@example.com")
	bobSession := e.insertSession(t, bob.id, row)

	if r := b.post("/account/sessions/end", url.Values{"session_id": {bobSession}}); r.status != http.StatusNotFound {
		t.Errorf("session of another user: status = %d, want 404", r.status)
	}
	if e.sessionRevoked(t, bobSession) {
		t.Error("the session of another user was revoked")
	}
	if r := b.post("/account/sessions/end", url.Values{"session_id": {current}}); r.status != http.StatusBadRequest {
		t.Errorf("current session: status = %d, want 400", r.status)
	}
	if e.sessionRevoked(t, current) {
		t.Error("the current session was revoked")
	}

	r := b.post("/account/sessions/end", url.Values{"session_id": {other}})
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/account" {
		t.Fatalf("status = %d, location = %q, want 303 to /account\n%s", r.status, r.header.Get("Location"), r.body)
	}
	if !e.sessionRevoked(t, other) || e.liveTokens(t, other) != 0 {
		t.Error("the other session or its token is not revoked")
	}
}

func TestAccountEndOthers(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	current := e.sessionOf(t, b.login(u))
	row := sessionRow{startedAt: e.now, lastSeen: e.now, expiresAt: e.now.Add(time.Hour)}
	s2 := e.insertSession(t, u.id, row)
	s3 := e.insertSession(t, u.id, row)

	r := b.post("/account/sessions/end-others", url.Values{})
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/account" {
		t.Fatalf("status = %d, location = %q, want 303 to /account\n%s", r.status, r.header.Get("Location"), r.body)
	}
	if !e.sessionRevoked(t, s2) || !e.sessionRevoked(t, s3) {
		t.Error("the other sessions are not revoked")
	}
	if e.sessionRevoked(t, current) {
		t.Error("the current session was revoked")
	}
}

func TestAccountPostNeedsOrigin(t *testing.T) {
	e := newEnv(t, false)
	u := e.addUser(t, "a@example.com")
	b := e.browser(t)
	b.login(u)
	other := e.insertSession(t, u.id, sessionRow{startedAt: e.now, lastSeen: e.now, expiresAt: e.now.Add(time.Hour)})

	for _, path := range []string{"/account/sessions/end", "/account/sessions/end-others"} {
		r := b.postFrom("", path, url.Values{"session_id": {other}})
		if r.status != http.StatusForbidden {
			t.Errorf("%s without Origin: status = %d, want 403", path, r.status)
		}
	}
	if e.sessionRevoked(t, other) {
		t.Error("a POST without Origin revoked a session")
	}
}
