package login

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
)

// StyleHash returns the CSP source of the <style> block of the pages, in the
// form 'sha256-<base64>'. It panics when the style template has no <style>
// block, so a broken template stops the start.
var StyleHash = sync.OnceValue(func() string {
	var b strings.Builder
	if err := templates.ExecuteTemplate(&b, "style", nil); err != nil {
		panic(err)
	}
	_, rest, ok := strings.Cut(b.String(), "<style>")
	if !ok {
		panic("login: the style template has no <style> block")
	}
	css, _, ok := strings.Cut(rest, "</style>")
	if !ok {
		panic("login: the style template has no </style>")
	}
	sum := sha256.Sum256([]byte(css))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
})

// SecurityHeaders sets the CSP and the other security headers of the
// auth-host pages. formAction must hold the app origins and schemes, because
// Chrome checks form-action on the redirect to the app after the login POST.
func SecurityHeaders(formAction []string) func(http.Handler) http.Handler {
	csp := "default-src 'none'; style-src " + StyleHash() +
		"; img-src data:; form-action " + strings.Join(append([]string{"'self'"}, formAction...), " ") +
		"; frame-ancestors 'none'; base-uri 'none'"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", csp)
			h.Set("X-Frame-Options", "DENY")
			h.Set("X-Content-Type-Options", "nosniff")
			// Not no-referrer or same-origin: they make browsers send
			// Origin: null on a form POST (same-origin only on a cross-origin
			// one, like the op form_post to the app). The POST handlers of the
			// auth host and of the apps check the Origin.
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
			next.ServeHTTP(w, r)
		})
	}
}
