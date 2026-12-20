package login

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityHeaders(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := templates.ExecuteTemplate(w, "login.html", page{}); err != nil {
			t.Errorf("render login.html: %v", err)
		}
	})
	rec := httptest.NewRecorder()
	SecurityHeaders([]string{"https://app.example", "myapp:"})(h).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))

	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; style-src " + StyleHash() +
			"; img-src data:; form-action 'self' https://app.example myapp:; frame-ancestors 'none'; base-uri 'none'",
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestStyleHashMatchesPage(t *testing.T) {
	var b strings.Builder
	if err := templates.ExecuteTemplate(&b, "login.html", page{}); err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(b.String(), "<style>")
	if !ok {
		t.Fatal("no <style> in login.html")
	}
	css, _, ok := strings.Cut(rest, "</style>")
	if !ok {
		t.Fatal("no </style> in login.html")
	}
	sum := sha256.Sum256([]byte(css))
	want := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	if got := strings.Trim(StyleHash(), "'"); got != want {
		t.Fatalf("StyleHash() = %q, want %q", got, want)
	}
}
