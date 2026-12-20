// Package login serves the login, TOTP, recovery code and invite pages of
// the auth host and keeps the auth-host session.
package login

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/KaloyanYosifov/auth/internal/auth"
	"github.com/KaloyanYosifov/auth/internal/metrics"
	"github.com/KaloyanYosifov/auth/internal/users"
	"github.com/KaloyanYosifov/auth/ratelimit"
	"github.com/KaloyanYosifov/auth/secretbox"
)

const (
	// pendingTTL is the time between the password step and the TOTP step.
	pendingTTL = 5 * time.Minute
	// maxBodyBytes limits the form body. The password goes to Argon2.
	maxBodyBytes = 64 << 10
)

const (
	msgInvalidCredentials = "The email or password is not correct." // #nosec G101 -- user-facing error message
	msgLocked             = "Too many failed attempts. Try again later."
	msgSetupIncomplete    = "The setup of this account is not complete. Open your invite link to finish it."
	msgInvalidCode        = "The code is not correct."
	msgRateLimited        = "Too many requests. Wait a minute and try again."
	msgRequestInvalid     = "This login request is not valid or has expired. Go back to the app and try again."
	msgTOTPStepInvalid    = "Enter your password first. Go back to the app and try again."
	msgInternal           = "Something went wrong. Try again later."
	msgForbidden          = "This request is not allowed."
	msgBadRequest         = "This request is not valid."
	msgPasswordTooShort   = "The password must have at least 8 characters."
	msgAlreadyRegistered  = "This account is already set up. Log in from the app."
	msgInviteInvalid      = "This invite link is not valid."
	msgInviteExpired      = "This invite link has expired. Ask for a new invite."
	msgInviteUsed         = "This invite link was already used."
	msgInviteNotAccepted  = "Set a password for this invite first."
	msgDisabled           = "This account is disabled."
	msgSessionNotFound    = "This session does not exist."
)

//go:embed templates/*.html
var templateFS embed.FS

var templates = template.Must(template.ParseFS(templateFS, "templates/*.html"))

// Deps are the parts that the login pages use.
type Deps struct {
	Pool    *pgxpool.Pool
	Users   *users.Store
	Refresh *auth.RefreshStore
	Lockout *auth.Lockout
	Limiter *ratelimit.IPLimiter
	// ClientIP returns the IP of the client for the rate limit.
	ClientIP     func(*http.Request) netip.Addr
	TOTPKey      []byte
	TOTPDisabled bool
	CookieSecure bool
	// Issuer is the issuer URL. POST requests must come from its origin.
	Issuer string
	// Callback returns the URL that finishes the auth request in op.
	Callback func(ctx context.Context, authRequestID string) string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Handler serves the login and invite pages.
type Handler struct {
	pool         *pgxpool.Pool
	users        *users.Store
	refresh      *auth.RefreshStore
	lockout      *auth.Lockout
	limiter      *ratelimit.IPLimiter
	clientIP     func(*http.Request) netip.Addr
	totpKey      []byte
	totpDisabled bool
	cookieSecure bool
	origin       string
	issuer       string
	totpIssuer   string
	callback     func(ctx context.Context, authRequestID string) string
	now          func() time.Time
}

// New makes the handler. It panics when Issuer is not an absolute URL.
func New(d Deps) *Handler {
	u, err := url.Parse(d.Issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		panic("login: issuer is not an absolute URL")
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	return &Handler{
		pool:         d.Pool,
		users:        d.Users,
		refresh:      d.Refresh,
		lockout:      d.Lockout,
		limiter:      d.Limiter,
		clientIP:     d.ClientIP,
		totpKey:      d.TOTPKey,
		totpDisabled: d.TOTPDisabled,
		cookieSecure: d.CookieSecure,
		origin:       u.Scheme + "://" + u.Host,
		issuer:       d.Issuer,
		totpIssuer:   u.Hostname(),
		callback:     d.Callback,
		now:          now,
	}
}

// Register adds the routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", h.loginPage)
	mux.HandleFunc("POST /login", h.post(h.login))
	mux.HandleFunc("GET /login/totp", h.secondFactorPage("totp.html"))
	mux.HandleFunc("POST /login/totp", h.post(h.secondFactor("totp.html", "code")))
	mux.HandleFunc("GET /login/recovery", h.secondFactorPage("recovery.html"))
	mux.HandleFunc("POST /login/recovery", h.post(h.secondFactor("recovery.html", "recovery_code")))
	mux.HandleFunc("GET /invite", h.invitePage)
	mux.HandleFunc("POST /invite", h.post(h.inviteAccept))
	mux.HandleFunc("POST /invite/confirm", h.post(h.inviteConfirm))
	mux.HandleFunc("GET /account", h.accountPage)
	mux.HandleFunc("GET /account/callback", h.accountCallback)
	mux.HandleFunc("POST /account/sessions/end", h.post(h.endSession))
	mux.HandleFunc("POST /account/sessions/end-others", h.post(h.endOtherSessions))
}

// dummyHash is the hash that login checks for an unknown email, so that the
// answer takes the same time as for a known email.
var dummyHash = sync.OnceValue(func() string {
	hash, err := auth.HashPassword("dummy password for unknown emails")
	if err != nil {
		panic(err)
	}
	return hash
})

// page is the data of all templates.
type page struct {
	AuthRequestID string
	Email         string
	Error         string
	Message       string
	Token         string
	Secret        string
	OTPURL        template.URL
	TOTPRequired  bool
	Codes         []string
	Sessions      []accountSession
}

func (h *Handler) render(w http.ResponseWriter, status int, name string, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = templates.ExecuteTemplate(w, name, p)
}

func (h *Handler) renderError(w http.ResponseWriter, status int, msg string) {
	h.render(w, status, "error.html", page{Message: msg})
}

// post checks the Origin header and the rate limit, and parses the form.
func (h *Handler) post(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != h.origin {
			h.renderError(w, http.StatusForbidden, msgForbidden)
			return
		}
		if !h.limiter.Allow(ratelimit.Key(h.clientIP(r)), h.now()) {
			h.renderError(w, http.StatusTooManyRequests, msgRateLimited)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		if err := r.ParseForm(); err != nil {
			h.renderError(w, http.StatusBadRequest, msgBadRequest)
			return
		}
		next(w, r)
	}
}

// loginRequest is an auth request that is not done and has not expired.
type loginRequest struct {
	id            string
	redirectURI   string
	state         string
	responseMode  string
	prompt        []string
	maxAge        *int64
	pendingUserID string
	pendingUntil  *time.Time
	browserHash   []byte
}

// loadRequest returns nil when the auth request is unknown, done or expired.
func (h *Handler) loadRequest(ctx context.Context, id string) (*loginRequest, error) {
	var req loginRequest
	err := h.pool.QueryRow(ctx,
		`SELECT id::text, redirect_uri, COALESCE(state, ''), COALESCE(response_mode, ''),
		        COALESCE(prompt, '{}'), max_age, COALESCE(pending_user_id::text, ''), pending_until,
		        browser_hash
		 FROM auth_requests WHERE id::text = $1 AND NOT done AND expires_at > $2`, id, h.now()).
		Scan(&req.id, &req.redirectURI, &req.state, &req.responseMode, &req.prompt, &req.maxAge,
			&req.pendingUserID, &req.pendingUntil, &req.browserHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &req, nil
}

// requestOrError loads the auth request of the authRequestID parameter and
// binds it to the browser. It writes the error page and returns nil when the
// request is not usable or belongs to another browser.
func (h *Handler) requestOrError(w http.ResponseWriter, r *http.Request) *loginRequest {
	req, err := h.loadRequest(r.Context(), r.FormValue("authRequestID"))
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return nil
	}
	if req == nil {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return nil
	}
	ok, err := h.bindBrowser(w, r, req)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return nil
	}
	if !ok {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return nil
	}
	return req
}

// bindBrowser ties the auth request to the browser cookie on its first use.
// It reports false when the request belongs to another browser.
func (h *Handler) bindBrowser(w http.ResponseWriter, r *http.Request, req *loginRequest) (bool, error) {
	secret := h.browserSecret(r)
	if req.browserHash != nil {
		return sameSecret(req.browserHash, secret), nil
	}
	if secret == "" {
		var err error
		if secret, err = randomSecret(); err != nil {
			return false, err
		}
	}
	tag, err := h.pool.Exec(r.Context(),
		`UPDATE auth_requests SET browser_hash = $2 WHERE id::text = $1 AND browser_hash IS NULL`,
		req.id, hashSecret(secret))
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	h.setBrowserCookie(w, secret)
	return true, nil
}

// RequireBrowser lets the op callback of an auth request through only from
// the browser that the request is bound to.
func (h *Handler) RequireBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var hash []byte
		err := h.pool.QueryRow(r.Context(),
			`SELECT browser_hash FROM auth_requests WHERE id::text = $1`, r.FormValue("id")).Scan(&hash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			h.renderError(w, http.StatusInternalServerError, msgInternal)
			return
		}
		if !sameSecret(hash, h.browserSecret(r)) {
			h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	req := h.requestOrError(w, r)
	if req == nil {
		return
	}
	sess, err := h.currentSession(r.Context(), r)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if sess != nil && h.sessionUsable(req, sess) {
		h.finish(w, r, req.id, sess.userID, sess)
		return
	}
	if slices.Contains(req.prompt, oidc.PromptNone) {
		h.redirectLoginRequired(w, r, req)
		return
	}
	h.render(w, http.StatusOK, "login.html", page{AuthRequestID: req.id})
}

// sessionUsable reports whether the session can finish the request without a
// new login. prompt=login and an exceeded max_age ask for a new login.
func (h *Handler) sessionUsable(req *loginRequest, sess *session) bool {
	if slices.Contains(req.prompt, oidc.PromptLogin) {
		return false
	}
	if req.maxAge != nil && h.now().Sub(sess.createdAt) >= time.Duration(*req.maxAge)*time.Second {
		return false
	}
	return true
}

// redirectLoginRequired sends the login_required error to the client. op
// checked the redirect URI when it created the auth request.
func (h *Handler) redirectLoginRequired(w http.ResponseWriter, r *http.Request, req *loginRequest) {
	u, err := url.Parse(req.redirectURI)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	v := url.Values{}
	if req.responseMode != string(oidc.ResponseModeFragment) {
		v = u.Query()
	}
	v.Set("error", string(oidc.LoginRequired))
	if req.state != "" {
		v.Set("state", req.state)
	}
	v.Set("iss", h.issuer)
	location := ""
	if req.responseMode == string(oidc.ResponseModeFragment) {
		// u.String() escapes Fragment again, so append the encoded values.
		u.Fragment = ""
		location = u.String() + "#" + v.Encode()
	} else {
		u.RawQuery = v.Encode()
		location = u.String()
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	req := h.requestOrError(w, r)
	if req == nil {
		return
	}
	email := strings.TrimSpace(r.PostFormValue("email"))
	password := r.PostFormValue("password")
	form := func(status int, msg string) {
		h.render(w, status, "login.html", page{AuthRequestID: req.id, Email: email, Error: msg})
	}
	if email == "" || password == "" {
		metrics.Logins.Inc("bad_credentials")
		form(http.StatusBadRequest, msgInvalidCredentials)
		return
	}
	ctx := r.Context()
	var (
		userID, hash string
		enabled      bool
	)
	err := h.pool.QueryRow(ctx,
		`SELECT id::text, password_hash, totp_enabled FROM users WHERE email = $1`, email).
		Scan(&userID, &hash, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		auth.VerifyPassword(password, dummyHash())
		metrics.Logins.Inc("bad_credentials")
		form(http.StatusUnauthorized, msgInvalidCredentials)
		return
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}

	switch err := h.lockout.CheckPassword(ctx, userID, password, hash); {
	case errors.Is(err, auth.ErrLocked):
		metrics.Logins.Inc("locked")
		form(http.StatusTooManyRequests, msgLocked)
		return
	case errors.Is(err, auth.ErrBadPassword):
		metrics.Logins.Inc("bad_credentials")
		form(http.StatusUnauthorized, msgInvalidCredentials)
		return
	case err != nil:
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if !enabled {
		metrics.Logins.Inc("setup_incomplete")
		form(http.StatusForbidden, msgSetupIncomplete)
		return
	}
	if h.totpDisabled {
		if err := h.lockout.Reset(ctx, userID); err != nil {
			h.renderError(w, http.StatusInternalServerError, msgInternal)
			return
		}
		h.finish(w, r, req.id, userID, nil)
		return
	}
	tag, err := h.pool.Exec(ctx,
		`UPDATE auth_requests SET pending_user_id = $2, pending_until = $3 WHERE id::text = $1 AND NOT done`,
		req.id, userID, h.now().Add(pendingTTL))
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if tag.RowsAffected() == 0 {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return
	}
	http.Redirect(w, r, "/login/totp?authRequestID="+url.QueryEscape(req.id), http.StatusSeeOther)
}

// pendingRequestOrError is requestOrError for the TOTP and recovery steps:
// the password step must have passed less than pendingTTL ago.
func (h *Handler) pendingRequestOrError(w http.ResponseWriter, r *http.Request) *loginRequest {
	req := h.requestOrError(w, r)
	if req == nil {
		return nil
	}
	if req.pendingUserID == "" || req.pendingUntil == nil || !req.pendingUntil.After(h.now()) {
		h.renderError(w, http.StatusBadRequest, msgTOTPStepInvalid)
		return nil
	}
	return req
}

func (h *Handler) secondFactorPage(tmpl string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req := h.pendingRequestOrError(w, r)
		if req == nil {
			return
		}
		h.render(w, http.StatusOK, tmpl, page{AuthRequestID: req.id})
	}
}

// secondFactor checks the TOTP code or the recovery code in the form field
// and finishes the login.
func (h *Handler) secondFactor(tmpl, field string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req := h.pendingRequestOrError(w, r)
		if req == nil {
			return
		}
		form := func(status int, msg string) {
			h.render(w, status, tmpl, page{AuthRequestID: req.id, Error: msg})
		}
		value := strings.TrimSpace(r.PostFormValue(field))
		if value == "" {
			metrics.Logins.Inc("bad_code")
			form(http.StatusBadRequest, msgInvalidCode)
			return
		}
		ctx := r.Context()
		userID := req.pendingUserID
		if err := h.lockout.Check(ctx, userID); err != nil {
			if errors.Is(err, auth.ErrLocked) {
				metrics.Logins.Inc("locked")
				form(http.StatusTooManyRequests, msgLocked)
			} else {
				h.renderError(w, http.StatusInternalServerError, msgInternal)
			}
			return
		}

		var code, recoveryCode string
		if field == "code" {
			code = value
		} else {
			recoveryCode = value
		}
		ok, err := h.checkSecondFactor(ctx, userID, code, recoveryCode)
		switch {
		case errors.Is(err, errSetupIncomplete):
			metrics.Logins.Inc("setup_incomplete")
			form(http.StatusForbidden, msgSetupIncomplete)
			return
		case errors.Is(err, auth.ErrLocked):
			metrics.Logins.Inc("locked")
			form(http.StatusTooManyRequests, msgLocked)
			return
		case err != nil:
			h.renderError(w, http.StatusInternalServerError, msgInternal)
			return
		case !ok:
			metrics.Logins.Inc("bad_code")
			form(http.StatusUnauthorized, msgInvalidCode)
			return
		}
		if err := h.lockout.Reset(ctx, userID); err != nil {
			h.renderError(w, http.StatusInternalServerError, msgInternal)
			return
		}
		h.finish(w, r, req.id, userID, nil)
	}
}

// finish marks the auth request as done for the user and redirects to the
// op callback. It uses the valid session of the request cookie when it
// belongs to the user, else it creates a new session and sets the cookie.
func (h *Handler) finish(w http.ResponseWriter, r *http.Request, authRequestID, userID string, sess *session) {
	ctx := r.Context()
	// Without sess, the user has just logged in.
	loggedIn := sess == nil
	if sess == nil {
		var err error
		if sess, err = h.currentSession(ctx, r); err != nil {
			h.renderError(w, http.StatusInternalServerError, msgInternal)
			return
		}
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// All logins pass here: password only, second factor and SSO. The key
	// share lock waits for the lock of a disable.
	var disabledAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT disabled_at FROM users WHERE id::text = $1 FOR KEY SHARE`, userID).
		Scan(&disabledAt); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if disabledAt != nil {
		metrics.Logins.Inc("disabled")
		h.renderError(w, http.StatusForbidden, msgDisabled)
		return
	}

	if sess != nil && sess.userID == userID {
		err = h.touchSession(ctx, tx, sess, loggedIn)
	} else {
		if sess != nil {
			// Another user logs in: end the old session but keep its refresh tokens, so its apps stay logged in.
			_, err = tx.Exec(ctx, `UPDATE auth_sessions SET revoked_at = $2 WHERE id = $1`, sess.id, h.now())
		}
		if err == nil {
			sess, err = h.createSession(ctx, tx, r, userID)
		}
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	tag, err := tx.Exec(ctx,
		`UPDATE auth_requests
		 SET user_id = $2, auth_session_id = $3, auth_time = $4, done = true,
		     pending_user_id = NULL, pending_until = NULL
		 WHERE id::text = $1 AND NOT done AND expires_at > $5`,
		authRequestID, userID, sess.id, sess.createdAt, h.now())
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if tag.RowsAffected() == 0 {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	// An SSO login with an existing session is not a login attempt.
	if loggedIn {
		metrics.Logins.Inc("ok")
	}
	h.setSessionCookie(w, sess.cookie)
	http.Redirect(w, r, h.callback(ctx, authRequestID), http.StatusSeeOther)
}

func (h *Handler) renderInviteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, users.ErrInviteInvalid):
		h.renderError(w, http.StatusBadRequest, msgInviteInvalid)
	case errors.Is(err, users.ErrInviteExpired):
		h.renderError(w, http.StatusBadRequest, msgInviteExpired)
	case errors.Is(err, users.ErrInviteUsed):
		h.renderError(w, http.StatusBadRequest, msgInviteUsed)
	default:
		h.renderError(w, http.StatusInternalServerError, msgInternal)
	}
}

func (h *Handler) invitePage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	inv, err := h.users.CheckInvite(r.Context(), token)
	if err != nil {
		h.renderInviteError(w, err)
		return
	}
	h.render(w, http.StatusOK, "invite.html", page{Token: token, Email: inv.Email})
}

// inviteAccept sets the password and a new TOTP secret of the invite user
// and shows the secret.
func (h *Handler) inviteAccept(w http.ResponseWriter, r *http.Request) {
	token := r.PostFormValue("token")
	ctx := r.Context()
	inv, err := h.users.CheckInvite(ctx, token)
	if err != nil {
		h.renderInviteError(w, err)
		return
	}
	hash, err := auth.HashPassword(r.PostFormValue("password"))
	if errors.Is(err, auth.ErrPasswordTooShort) {
		h.render(w, http.StatusBadRequest, "invite.html",
			page{Token: token, Email: inv.Email, Error: msgPasswordTooShort})
		return
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}

	tx, err := h.pool.Begin(ctx)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The invite has no user ID. A reset-TOTP invite is for a user who
	// exists, so the user is found by the invite email.
	var (
		userID  string
		enabled bool
		exists  = true
	)
	err = tx.QueryRow(ctx,
		`SELECT id::text, totp_enabled FROM users WHERE email = $1 FOR UPDATE`, inv.Email).
		Scan(&userID, &enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		exists = false
		err = tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&userID)
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if enabled {
		h.renderError(w, http.StatusConflict, msgAlreadyRegistered)
		return
	}

	secret, otpURL, err := auth.NewTOTPSecret(h.totpIssuer, inv.Email)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	sealed, err := secretbox.Seal(h.totpKey, []byte(secret), userID)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if exists {
		_, err = tx.Exec(ctx,
			`UPDATE users SET password_hash = $2, totp_secret_enc = $3, totp_last_step = NULL, role = $4
			 WHERE id = $1`, userID, hash, sealed, inv.Role)
	} else {
		_, err = tx.Exec(ctx,
			`INSERT INTO users (id, email, password_hash, totp_secret_enc, role)
			 VALUES ($1, $2, $3, $4, $5)`, userID, inv.Email, hash, sealed, inv.Role)
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	h.render(w, http.StatusOK, "invite_totp.html", page{
		Token:        token,
		Secret:       secret,
		OTPURL:       template.URL(otpURL), // #nosec G203 -- built by auth.NewTOTPSecret
		TOTPRequired: !h.totpDisabled,
	})
}

// inviteConfirm checks the TOTP code, uses the invite and shows the
// recovery codes.
func (h *Handler) inviteConfirm(w http.ResponseWriter, r *http.Request) {
	token := r.PostFormValue("token")
	ctx := r.Context()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	inv, err := h.users.AcceptInvite(ctx, tx, token)
	if err != nil {
		h.renderInviteError(w, err)
		return
	}
	var (
		userID  string
		sealed  []byte
		enabled bool
	)
	err = tx.QueryRow(ctx,
		`SELECT id::text, totp_secret_enc, totp_enabled FROM users WHERE email = $1 FOR UPDATE`,
		inv.Email).Scan(&userID, &sealed, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (sealed == nil || enabled)) {
		h.renderError(w, http.StatusBadRequest, msgInviteNotAccepted)
		return
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	secret, err := secretbox.Open(h.totpKey, sealed, userID)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	var step int64
	if !h.totpDisabled {
		var ok bool
		step, ok = auth.Verify(string(secret), strings.TrimSpace(r.PostFormValue("code")), h.now(), 0)
		if !ok {
			h.render(w, http.StatusBadRequest, "invite_totp.html", page{
				Token:        token,
				Secret:       string(secret),
				TOTPRequired: true,
				Error:        msgInvalidCode,
			})
			return
		}
	}

	codes, hashes, err := auth.GenerateRecoveryCodes()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if _, err := tx.Exec(ctx,
		`UPDATE users SET totp_enabled = true, totp_last_step = $2 WHERE id = $1`, userID, step); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM recovery_codes WHERE user_id = $1`, userID); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	for _, hash := range hashes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)`, userID, hash); err != nil {
			h.renderError(w, http.StatusInternalServerError, msgInternal)
			return
		}
	}
	if err := tx.Commit(ctx); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	h.render(w, http.StatusOK, "recovery_codes.html", page{Codes: codes})
}
