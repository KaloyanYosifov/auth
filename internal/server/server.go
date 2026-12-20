// Package server wires the OIDC provider, the login pages and the health
// check of auth-server.
package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/cors"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/KaloyanYosifov/auth/httpx"
	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/clients"
	"github.com/KaloyanYosifov/auth/internal/config"
	"github.com/KaloyanYosifov/auth/internal/keys"
	"github.com/KaloyanYosifov/auth/internal/login"
	"github.com/KaloyanYosifov/auth/internal/metrics"
	"github.com/KaloyanYosifov/auth/internal/oidcstore"
	"github.com/KaloyanYosifov/auth/internal/users"
	"github.com/KaloyanYosifov/auth/ratelimit"
)

// sessionCookieName is the auth-host session cookie of the login package.
const sessionCookieName = "auth_session"

// New makes the auth-server HTTP server on cfg.ListenAddr.
func New(cfg *config.Config, pool *pgxpool.Pool, logger *slog.Logger) (*http.Server, error) {
	keySet, err := keys.Parse(cfg.SigningKeysPEM, cfg.ActiveKID)
	if err != nil {
		return nil, err
	}
	registry, err := clients.Load(cfg.ClientsFile, os.Getenv)
	if err != nil {
		return nil, err
	}
	if err := registry.AddAccountClient(cfg.Issuer); err != nil {
		return nil, err
	}

	store := oidcstore.New(pool, registry, keySet, time.Now)
	store.TOTPDisabled = cfg.TOTPDisabled
	store.Logger = logger

	opts := []op.Option{
		// The op default allows every origin with credentials.
		op.WithCORSOptions(&cors.Options{
			AllowOriginFunc:  registry.AllowedOrigin,
			AllowedMethods:   []string{http.MethodGet, http.MethodPost},
			AllowedHeaders:   []string{"Authorization", "Content-Type"},
			AllowCredentials: false,
			MaxAge:           600,
		}),
		// The op verifiers accept only RSA and ECDSA when no algorithm is set.
		op.WithIDTokenHintVerifierOpts(op.WithSupportedIDTokenHintSigningAlgorithms(string(jose.EdDSA))),
		op.WithAccessTokenVerifierOpts(op.WithSupportedAccessTokenSigningAlgorithms(string(jose.EdDSA))),
	}
	if isLocalhostURL(cfg.Issuer) {
		opts = append(opts, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(&op.Config{
		CryptoKey:             cfg.CryptoKey,
		CodeMethodS256:        true,
		AuthMethodPost:        false,
		GrantTypeRefreshToken: true,
		SupportedScopes:       []string{oidc.ScopeOpenID, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
	}, store, op.StaticIssuer(cfg.Issuer), opts...)
	if err != nil {
		return nil, fmt.Errorf("oidc provider: %w", err)
	}

	lockout := auth.NewLockout(pool)
	loginHandler := login.New(login.Deps{
		Pool:    pool,
		Users:   users.NewStore(pool),
		Refresh: auth.NewRefreshStore(pool),
		Lockout: lockout,
		Limiter: ratelimit.NewIPLimiter(),
		ClientIP: func(r *http.Request) netip.Addr {
			return httpx.ClientIP(r, cfg.TrustedProxyCIDRs)
		},
		TOTPKey:      cfg.TOTPEncKey,
		TOTPDisabled: cfg.TOTPDisabled,
		CookieSecure: cfg.CookieSecure,
		Issuer:       cfg.Issuer,
		Callback:     op.AuthCallbackURL(provider),
	})
	loginMux := http.NewServeMux()
	loginHandler.Register(loginMux)
	// The op routes stay without the CSP: the op form_post page has an inline script.
	secure := login.SecurityHeaders(registry.FormActionSources())

	mux := http.NewServeMux()
	// The login routes are outside the op router, so they get no CORS headers.
	for _, p := range []string{"/login", "/login/", "/invite", "/invite/", "/account", "/account/"} {
		mux.Handle(p, secure(loginMux))
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := store.Health(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/authorize", requirePKCE(registry, provider))
	// Only the browser that finished the login gets the code.
	// op renders the form_post page here, so only the error page of
	// RequireBrowser keeps the login headers.
	mux.Handle("/authorize/callback", secure(loginHandler.RequireBrowser(formPostHeaders(provider))))
	mux.Handle("/end_session", endSession(provider, cfg.CookieSecure))
	mux.Handle("/", provider)

	return &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}, nil
}

// NewMetrics makes the /metrics server. It has its own listener because the
// public route sends every path of the main port to the server.
func NewMetrics(addr string) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.Handler())
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// requirePKCE refuses an auth request of a public client without an S256
// code challenge. op checks PKCE only at the token endpoint.
func requirePKCE(registry *clients.Registry, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodPost {
			c, ok := registry.Get(r.FormValue("client_id"))
			if ok && c.AuthMethod() == oidc.AuthMethodNone &&
				(r.FormValue("code_challenge") == "" ||
					r.FormValue("code_challenge_method") != string(oidc.CodeChallengeMethodS256)) {
				op.RequestError(w, r, oidc.ErrInvalidRequest().
					WithDescription("a public client must send a code_challenge with the S256 method"), nil)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// formPostHeaders removes the CSP, because the op form_post page has an inline
// script. Only the origin policy keeps the Origin header on a POST from https
// to an http app.
func formPostHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Del("Content-Security-Policy")
		w.Header().Set("Referrer-Policy", "origin")
		next.ServeHTTP(w, r)
	})
}

// endSession gives the auth_session cookie to TerminateSessionFromRequest
// and deletes the cookie when op redirects after the logout.
func endSession(next http.Handler, secure bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(sessionCookieName); err == nil {
			r = r.WithContext(oidcstore.WithSessionCookie(r.Context(), c.Value))
		}
		next.ServeHTTP(&logoutWriter{ResponseWriter: w, secure: secure}, r)
	})
}

// logoutWriter deletes the session cookie on the redirect of a successful
// logout. op answers errors with other status codes.
type logoutWriter struct {
	http.ResponseWriter
	secure      bool
	wroteHeader bool
}

func (w *logoutWriter) WriteHeader(status int) {
	if !w.wroteHeader && status == http.StatusFound {
		// Secure comes from COOKIE_SECURE. It is false only for local HTTP development.
		http.SetCookie(w.ResponseWriter, &http.Cookie{ // #nosec G124
			Name:     sessionCookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   w.secure,
			SameSite: http.SameSiteLaxMode,
		})
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *logoutWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

func isLocalhostURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}
