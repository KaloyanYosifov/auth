package login

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KaloyanYosifov/auth/internal/clients"
)

const (
	// accountCookieName holds "<state>.<PKCE verifier>" of the login of the
	// sessions page.
	accountCookieName = "account_login"
	accountLoginTTL   = 10 * time.Minute
	accountDateFormat = "2006-01-02 15:04"
)

// accountSession is one row of the sessions page.
type accountSession struct {
	ID       string
	Apps     string
	Device   string
	Started  string
	LastUsed string
	Current  bool
}

// accountPage shows the sessions of the user. Without a session, it starts
// a login of the account client.
func (h *Handler) accountPage(w http.ResponseWriter, r *http.Request) {
	sess, err := h.currentSession(r.Context(), r)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if sess == nil {
		h.startAccountLogin(w, r)
		return
	}
	sessions, err := h.listSessions(r, sess)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	h.render(w, http.StatusOK, "account.html", page{Sessions: sessions})
}

func (h *Handler) startAccountLogin(w http.ResponseWriter, r *http.Request) {
	state, err := randomSecret()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	verifier, err := randomSecret()
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	h.setAccountCookie(w, state+"."+verifier, int(accountLoginTTL.Seconds()))
	q := url.Values{
		"client_id":             {clients.AccountClientID},
		"redirect_uri":          {h.issuer + "/account/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {state},
		"code_challenge":        {codeChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, "/authorize?"+q.Encode(), http.StatusSeeOther)
}

// accountCallback ends the login of the sessions page. finish already set
// the auth_session cookie, so it only checks and deletes the auth request.
func (h *Handler) accountCallback(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(accountCookieName)
	h.setAccountCookie(w, "", -1)
	if err != nil {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return
	}
	state, verifier, ok := strings.Cut(c.Value, ".")
	q := r.URL.Query()
	code := q.Get("code")
	if !ok || state == "" || verifier == "" || code == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(q.Get("state"))) != 1 {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return
	}

	ctx := r.Context()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var challenge string
	err = tx.QueryRow(ctx,
		`DELETE FROM auth_requests
		 WHERE code_hash = $1 AND client_id = $2 AND done AND expires_at > $3
		 RETURNING COALESCE(code_challenge, '')`,
		hashSecret(code), clients.AccountClientID, h.now()).Scan(&challenge)
	if errors.Is(err, pgx.ErrNoRows) {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	// A wrong verifier rolls the delete back.
	if subtle.ConstantTimeCompare([]byte(challenge), []byte(codeChallenge(verifier))) != 1 {
		h.renderError(w, http.StatusBadRequest, msgRequestInvalid)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

// listSessions returns the sessions of the user that are not revoked and
// are not expired or still have a live refresh token.
func (h *Handler) listSessions(r *http.Request, current *session) ([]accountSession, error) {
	rows, err := h.pool.Query(r.Context(),
		`SELECT s.id::text, s.user_agent, s.started_at,
		        GREATEST(s.last_seen_at, max(t.last_used_at)) AS last_used,
		        COALESCE(array_agg(DISTINCT t.client_id ORDER BY t.client_id) FILTER (WHERE t.id IS NOT NULL), '{}')
		 FROM auth_sessions s
		 LEFT JOIN refresh_tokens t
		   ON t.auth_session_id = s.id AND t.revoked_at IS NULL AND t.expires_at > $2
		 WHERE s.user_id::text = $1 AND s.revoked_at IS NULL
		 GROUP BY s.id
		 HAVING s.expires_at > $2 OR count(t.id) > 0
		 ORDER BY last_used DESC`, current.userID, h.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []accountSession
	for rows.Next() {
		var (
			s                 accountSession
			started, lastUsed time.Time
			apps              []string
		)
		if err := rows.Scan(&s.ID, &s.Device, &started, &lastUsed, &apps); err != nil {
			return nil, err
		}
		s.Apps = strings.Join(apps, ", ")
		s.Started = started.UTC().Format(accountDateFormat)
		s.LastUsed = lastUsed.UTC().Format(accountDateFormat)
		s.Current = s.ID == current.id
		list = append(list, s)
	}
	return list, rows.Err()
}

// accountSessionOrError returns the session of the request, or writes the
// error page and returns nil.
func (h *Handler) accountSessionOrError(w http.ResponseWriter, r *http.Request) *session {
	sess, err := h.currentSession(r.Context(), r)
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return nil
	}
	if sess == nil {
		h.renderError(w, http.StatusForbidden, msgForbidden)
		return nil
	}
	return sess
}

func (h *Handler) endSession(w http.ResponseWriter, r *http.Request) {
	sess := h.accountSessionOrError(w, r)
	if sess == nil {
		return
	}
	id := r.PostFormValue("session_id")
	if id == sess.id {
		h.renderError(w, http.StatusBadRequest, msgBadRequest)
		return
	}
	var owner string
	err := h.pool.QueryRow(r.Context(),
		`SELECT user_id::text FROM auth_sessions WHERE id::text = $1`, id).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != sess.userID) {
		h.renderError(w, http.StatusNotFound, msgSessionNotFound)
		return
	}
	if err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	if err := h.refresh.RevokeAuthSession(r.Context(), id); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (h *Handler) endOtherSessions(w http.ResponseWriter, r *http.Request) {
	sess := h.accountSessionOrError(w, r)
	if sess == nil {
		return
	}
	if _, err := h.refresh.RevokeOtherAuthSessions(r.Context(), sess.userID, sess.id); err != nil {
		h.renderError(w, http.StatusInternalServerError, msgInternal)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (h *Handler) setAccountCookie(w http.ResponseWriter, value string, maxAge int) {
	// Secure comes from COOKIE_SECURE. It is false only for local HTTP development.
	http.SetCookie(w, &http.Cookie{ // #nosec G124
		Name:     accountCookieName,
		Value:    value,
		Path:     "/account",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// codeChallenge returns the PKCE S256 challenge of the verifier.
func codeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
