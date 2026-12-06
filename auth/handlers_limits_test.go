package auth_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/KaloyanYosifov/go-shares/auth"
)

const limitsPassword = "limits test password 42"

// registerWithoutTOTP accepts and confirms an invite on an env with
// TOTPDisabled.
func registerWithoutTOTP(t *testing.T, env *authEnv, email string) {
	t.Helper()
	token := env.invite(email)
	rec := env.do("POST", "/api/auth/invite/accept", map[string]string{"token": token, "password": limitsPassword})
	if rec.Code != http.StatusOK {
		t.Fatalf("accept: %d %s", rec.Code, rec.Body)
	}
	rec = env.do("POST", "/api/auth/invite/confirm", map[string]string{"token": token, "code": ""})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
}

func TestTOTPDisabledLoginResetsFailures(t *testing.T) {
	env := newAuthEnvWith(t, auth.Deps{TOTPDisabled: true})
	registerWithoutTOTP(t, env, "reset@example.com")

	for range 3 {
		rec := env.do("POST", "/api/auth/login", map[string]string{"email": "reset@example.com", "password": "wrong password"})
		wantError(t, rec, http.StatusUnauthorized, "invalid_credentials")
	}
	rec := env.do("POST", "/api/auth/login", map[string]string{"email": "reset@example.com", "password": limitsPassword})
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}

	var failed int
	err := env.pool.QueryRow(context.Background(),
		`SELECT failed_logins FROM users WHERE email = $1`, "reset@example.com").Scan(&failed)
	if err != nil {
		t.Fatal(err)
	}
	if failed != 0 {
		t.Fatalf("failed_logins = %d after a successful login, want 0", failed)
	}
}

func TestLargeBodyRejected(t *testing.T) {
	env := newAuthEnv(t, true)
	big := strings.Repeat("a", 100<<10)
	rec := env.do("POST", "/api/auth/login", map[string]string{"email": "nobody@example.com", "password": big})
	wantError(t, rec, http.StatusBadRequest, "invalid_request")
}
