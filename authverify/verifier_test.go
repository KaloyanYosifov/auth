package authverify_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/KaloyanYosifov/auth/authverify"
)

const testIssuer = "https://auth.example.com"

type testKey struct {
	kid  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newKey(t *testing.T, kid string) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{kid: kid, priv: priv, pub: pub}
}

// jwksServer serves the keys that the test sets and counts the requests.
type jwksServer struct {
	*httptest.Server
	mu       sync.Mutex
	keys     []testKey
	fail     bool
	requests atomic.Int32
}

func newJWKSServer(t *testing.T, keys ...testKey) *jwksServer {
	t.Helper()
	s := &jwksServer{keys: keys}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.fail {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		var set struct {
			Keys []map[string]string `json:"keys"`
		}
		for _, k := range s.keys {
			set.Keys = append(set.Keys, map[string]string{
				"kty": "OKP",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(k.pub),
				"kid": k.kid,
				"use": "sig",
				"alg": "EdDSA",
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) setKeys(keys ...testKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = keys
}

func (s *jwksServer) setFail(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = fail
}

func newVerifier(t *testing.T, s *jwksServer, audience string) *authverify.Verifier {
	t.Helper()
	v, err := authverify.New(authverify.Config{Issuer: testIssuer, JWKSURL: s.URL, Audience: audience})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type claims struct {
	jwt.RegisteredClaims
	Email  string `json:"email,omitempty"`
	Azp    string `json:"azp,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	AtHash string `json:"at_hash,omitempty"`
}

func validClaims(audience ...string) claims {
	now := time.Now()
	return claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   "0b6f3c2e-6f0a-4f43-9d55-6a1f7c0e9a11",
			Audience:  audience,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
		},
		Email: "a@example.com",
	}
}

func sign(t *testing.T, k testKey, c claims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
	tok.Header["kid"] = k.kid
	s, err := tok.SignedString(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type seen struct {
	called bool
	userID string
	email  string
}

// call sends a request with the Authorization header through RequireUser.
func call(v *authverify.Verifier, authorization string) (*httptest.ResponseRecorder, *seen) {
	got := &seen{}
	h := v.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.called = true
		got.userID = authverify.UserID(r.Context())
		got.email = authverify.Email(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/thing", nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec, got
}

func assertPass(t *testing.T, v *authverify.Verifier, token string) *seen {
	t.Helper()
	rec, got := call(v, "Bearer "+token)
	if rec.Code != http.StatusNoContent || !got.called {
		t.Fatalf("status = %d, next called = %v, want 204 and true", rec.Code, got.called)
	}
	return got
}

func assertUnauthorized(t *testing.T, v *authverify.Verifier, authorization string) {
	t.Helper()
	rec, got := call(v, authorization)
	if got.called {
		t.Fatal("next was called")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if h := rec.Header().Get("WWW-Authenticate"); h != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want Bearer", h)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	if len(body) != 1 || body["error"] != "unauthorized" {
		t.Errorf("body = %v, want {\"error\":\"unauthorized\"}", body)
	}
}

func TestValidToken(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	c := validClaims("tg-api")

	got := assertPass(t, v, sign(t, a, c))
	if got.userID != c.Subject {
		t.Errorf("UserID = %q, want %q", got.userID, c.Subject)
	}
	if got.email != c.Email {
		t.Errorf("Email = %q, want %q", got.email, c.Email)
	}
}

func TestWrongAudience(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	assertUnauthorized(t, v, "Bearer "+sign(t, a, validClaims("mt-api")))
}

func TestOtherClientAudience(t *testing.T) {
	a := newKey(t, "a")
	s := newJWKSServer(t, a)
	token := sign(t, a, validClaims("mt-api", "mt-powersync"))
	for _, aud := range []string{"tg-api", "tg-powersync"} {
		t.Run(aud, func(t *testing.T) {
			assertUnauthorized(t, newVerifier(t, s, aud), "Bearer "+token)
		})
	}
}

func TestWrongIssuer(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	c := validClaims("tg-api")
	c.Issuer = "https://other.example.com"
	assertUnauthorized(t, v, "Bearer "+sign(t, a, c))
}

func TestExpired(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	c := validClaims("tg-api")
	c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Second))
	assertUnauthorized(t, v, "Bearer "+sign(t, a, c))
}

func TestNoBearer(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	for name, header := range map[string]string{
		"no header": "",
		"basic":     "Basic dXNlcjpwYXNz",
		"empty":     "Bearer ",
	} {
		t.Run(name, func(t *testing.T) {
			assertUnauthorized(t, v, header)
		})
	}
}

func TestWrongAlgorithm(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims("tg-api"))
	tok.Header["kid"] = a.kid
	token, err := tok.SignedString([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	assertUnauthorized(t, v, "Bearer "+token)
}

func TestUnknownKidRefetch(t *testing.T) {
	a, b, c := newKey(t, "a"), newKey(t, "b"), newKey(t, "c")
	s := newJWKSServer(t, a)
	v := newVerifier(t, s, "tg-api")

	assertPass(t, v, sign(t, a, validClaims("tg-api")))
	before := s.requests.Load()

	s.setKeys(a, b)
	assertPass(t, v, sign(t, b, validClaims("tg-api")))
	if n := s.requests.Load() - before; n != 1 {
		t.Fatalf("extra requests for kid b = %d, want 1", n)
	}

	before = s.requests.Load()
	assertUnauthorized(t, v, "Bearer "+sign(t, c, validClaims("tg-api")))
	if n := s.requests.Load() - before; n != 0 {
		t.Fatalf("requests for kid c = %d, want 0", n)
	}
}

func TestRotationTwoKeys(t *testing.T) {
	a, b := newKey(t, "a"), newKey(t, "b")
	v := newVerifier(t, newJWKSServer(t, a, b), "tg-api")
	assertPass(t, v, sign(t, a, validClaims("tg-api")))
	assertPass(t, v, sign(t, b, validClaims("tg-api")))
}

func TestFetchFailureKeepsKeys(t *testing.T) {
	a, b := newKey(t, "a"), newKey(t, "b")
	s := newJWKSServer(t, a)
	v := newVerifier(t, s, "tg-api")
	assertPass(t, v, sign(t, a, validClaims("tg-api")))

	s.setFail(true)
	// The unknown kid makes the verifier fetch again, and that fetch fails.
	assertUnauthorized(t, v, "Bearer "+sign(t, b, validClaims("tg-api")))
	assertPass(t, v, sign(t, a, validClaims("tg-api")))
}

func TestIDTokenRejected(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "mt-api")
	for name, change := range map[string]func(*claims){
		"azp":     func(c *claims) { c.Azp = "money-tracker" },
		"nonce":   func(c *claims) { c.Nonce = "n-1" },
		"at_hash": func(c *claims) { c.AtHash = "h-1" },
	} {
		t.Run(name, func(t *testing.T) {
			c := validClaims("money-tracker", "mt-api")
			change(&c)
			assertUnauthorized(t, v, "Bearer "+sign(t, a, c))
		})
	}
}

func TestCanceledRequestStillLoadsKeys(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "/api/thing", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+sign(t, a, validClaims("tg-api")))
	rec := httptest.NewRecorder()
	v.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	assertPass(t, v, sign(t, a, validClaims("tg-api")))
}

func TestNewRejectsEmptyConfig(t *testing.T) {
	full := authverify.Config{Issuer: testIssuer, JWKSURL: "https://auth.example.com/keys", Audience: "tg-api"}
	for name, change := range map[string]func(*authverify.Config){
		"issuer":   func(c *authverify.Config) { c.Issuer = "" },
		"jwks url": func(c *authverify.Config) { c.JWKSURL = "" },
		"audience": func(c *authverify.Config) { c.Audience = "" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := full
			change(&cfg)
			if _, err := authverify.New(cfg); err == nil {
				t.Fatal("New returned no error")
			}
		})
	}
}

func TestNoKeysUntilFirstRequest(t *testing.T) {
	s := newJWKSServer(t, newKey(t, "a"))
	newVerifier(t, s, "tg-api")
	if n := s.requests.Load(); n != 0 {
		t.Fatalf("requests = %d, want 0", n)
	}
}

func TestBearerSchemeAnyCase(t *testing.T) {
	a := newKey(t, "a")
	v := newVerifier(t, newJWKSServer(t, a), "tg-api")
	token := sign(t, a, validClaims("tg-api"))
	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		t.Run(scheme, func(t *testing.T) {
			rec, got := call(v, scheme+" "+token)
			if rec.Code != http.StatusNoContent || !got.called {
				t.Fatalf("status = %d, next called = %v, want 204 and true", rec.Code, got.called)
			}
		})
	}
	assertUnauthorized(t, v, "Basic "+token)
}
