package clients

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

const productionFile = `
clients:
  - id: money-tracker
    type: public                        # public | confidential
    redirect_uris:
      - https://money.kyosifov.com/auth/callback
      - moneytracker://auth/callback
    post_logout_redirect_uris:
      - https://money.kyosifov.com/login
      - moneytracker://login
    audience: [mt-api, mt-powersync]
    refresh: true                       # adds the refresh_token grant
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
    secret_env: MY_PLAYER_CLIENT_SECRET # name of the env var that holds the secret
    redirect_uris:
      - https://my-player.kyosifov.com/api/oidc/callback
    post_logout_redirect_uris:
      - https://my-player.kyosifov.com/
      - myplayer://logout
    audience: []
    refresh: false
`

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

var prodEnv = env(map[string]string{"MY_PLAYER_CLIENT_SECRET": "s3cret"})

func loadProduction(t *testing.T) *Registry {
	t.Helper()
	reg, err := Load(writeFile(t, productionFile), prodEnv)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestLoadValid(t *testing.T) {
	reg := loadProduction(t)

	for _, id := range []string{"money-tracker", "todo-grande", "my-player"} {
		c, ok := reg.Get(id)
		if !ok {
			t.Fatalf("client %s not found", id)
		}
		if c.GetID() != id {
			t.Errorf("GetID = %s, want %s", c.GetID(), id)
		}
	}
	if _, ok := reg.Get("unknown"); ok {
		t.Error("unknown client found")
	}

	mp, _ := reg.Get("my-player")
	if got := mp.RedirectURIs(); !slices.Equal(got, []string{"https://my-player.kyosifov.com/api/oidc/callback"}) {
		t.Errorf("RedirectURIs = %v", got)
	}
	if got := mp.PostLogoutRedirectURIs(); !slices.Equal(got, []string{"https://my-player.kyosifov.com/", "myplayer://logout"}) {
		t.Errorf("PostLogoutRedirectURIs = %v", got)
	}
	if mp.ApplicationType() != op.ApplicationTypeWeb {
		t.Errorf("ApplicationType = %v, want web", mp.ApplicationType())
	}
	if mp.AuthMethod() != oidc.AuthMethodBasic {
		t.Errorf("AuthMethod = %v, want basic", mp.AuthMethod())
	}
	if slices.Contains(mp.GrantTypes(), oidc.GrantTypeRefreshToken) {
		t.Error("my-player has the refresh token grant")
	}
	if !mp.IDTokenUserinfoClaimsAssertion() {
		t.Error("my-player IDTokenUserinfoClaimsAssertion = false")
	}
	if len(mp.Audience()) != 0 {
		t.Errorf("my-player Audience = %v, want empty", mp.Audience())
	}
	if got := mp.LoginURL("abc"); got != "/login?authRequestID=abc" {
		t.Errorf("LoginURL = %s", got)
	}
	if mp.AccessTokenType() != op.AccessTokenTypeJWT {
		t.Error("AccessTokenType is not JWT")
	}
	if !slices.Equal(mp.ResponseTypes(), []oidc.ResponseType{oidc.ResponseTypeCode}) {
		t.Errorf("ResponseTypes = %v", mp.ResponseTypes())
	}
}

func TestPublicClientMethods(t *testing.T) {
	reg := loadProduction(t)
	mt, _ := reg.Get("money-tracker")

	if mt.AuthMethod() != oidc.AuthMethodNone {
		t.Errorf("AuthMethod = %v, want none", mt.AuthMethod())
	}
	if mt.ApplicationType() != op.ApplicationTypeNative {
		t.Errorf("ApplicationType = %v, want native", mt.ApplicationType())
	}
	if !slices.Contains(mt.GrantTypes(), oidc.GrantTypeRefreshToken) {
		t.Errorf("GrantTypes = %v, want the refresh token grant", mt.GrantTypes())
	}
	if !slices.Contains(mt.GrantTypes(), oidc.GrantTypeCode) {
		t.Errorf("GrantTypes = %v, want the code grant", mt.GrantTypes())
	}
	if got := mt.Audience(); !slices.Equal(got, []string{"mt-api", "mt-powersync"}) {
		t.Errorf("Audience = %v", got)
	}
	if mt.IDTokenUserinfoClaimsAssertion() {
		t.Error("money-tracker IDTokenUserinfoClaimsAssertion = true")
	}
}

func TestCheckSecret(t *testing.T) {
	reg := loadProduction(t)
	mp, _ := reg.Get("my-player")
	if !mp.CheckSecret("s3cret") {
		t.Error("right secret rejected")
	}
	if mp.CheckSecret("wrong") {
		t.Error("wrong secret accepted")
	}
	if mp.CheckSecret("") {
		t.Error("empty secret accepted")
	}
}

func TestAllowedOrigin(t *testing.T) {
	reg := loadProduction(t)
	for _, o := range []string{"https://money.kyosifov.com", "https://todo.kyosifov.com"} {
		if !reg.AllowedOrigin(o) {
			t.Errorf("%q not allowed", o)
		}
	}
	for _, o := range []string{
		"https://my-player.kyosifov.com",
		"https://evil.example",
		"https://money.kyosifov.com.evil.example",
		"http://money.kyosifov.com",
		"",
	} {
		if reg.AllowedOrigin(o) {
			t.Errorf("%q allowed", o)
		}
	}
}

func expectLoadError(t *testing.T, content string, getenv func(string) string, want string) {
	t.Helper()
	_, err := Load(writeFile(t, content), getenv)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not contain %q", err, want)
	}
}

func TestDuplicateID(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: public
    redirect_uris: [https://a.example/cb]
  - id: a
    type: public
    redirect_uris: [https://b.example/cb]
`, env(nil), "duplicate")
}

func TestUnknownType(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: hybrid
    redirect_uris: [https://a.example/cb]
`, env(nil), "type")
}

func TestPublicWithSecretEnv(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: public
    secret_env: A_SECRET
    redirect_uris: [https://a.example/cb]
`, env(map[string]string{"A_SECRET": "x"}), "secret_env")
}

func TestConfidentialWithoutSecretEnv(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: confidential
    redirect_uris: [https://a.example/cb]
`, env(nil), "secret_env")
}

func TestConfidentialEmptySecret(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: confidential
    secret_env: A_SECRET
    redirect_uris: [https://a.example/cb]
`, env(nil), "A_SECRET")
}

func TestNoRedirectURIs(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: public
`, env(nil), "redirect_uris")
}

func TestRedirectURINotAbsolute(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: public
    redirect_uris: [/auth/callback]
`, env(nil), "/auth/callback")
}

func TestRedirectURIHTTPNotLocalhost(t *testing.T) {
	expectLoadError(t, `
clients:
  - id: a
    type: public
    redirect_uris: [http://a.example/cb]
`, env(nil), "http://a.example/cb")
}

func TestRedirectURIHTTPLocalhost(t *testing.T) {
	_, err := Load(writeFile(t, `
clients:
  - id: a
    type: public
    redirect_uris: [http://localhost:8081/cb, http://127.0.0.1:8081/cb]
`), env(nil))
	if err != nil {
		t.Fatal(err)
	}
}

func TestFormActionSources(t *testing.T) {
	reg := loadProduction(t)
	want := []string{
		"https://money.kyosifov.com",
		"https://" + clientMyPlayer + ".kyosifov.com",
		"https://todo.kyosifov.com",
		"moneytracker:",
		"todogrande:",
	}
	if got := reg.FormActionSources(); !slices.Equal(got, want) {
		t.Fatalf("FormActionSources() = %v, want %v", got, want)
	}
}

func TestAddAccountClient(t *testing.T) {
	reg := loadProduction(t)
	if err := reg.AddAccountClient("https://auth.example.com"); err != nil {
		t.Fatal(err)
	}
	c, ok := reg.Get(AccountClientID)
	if !ok {
		t.Fatal("account client not found")
	}
	if c.GetID() != "account" {
		t.Errorf("GetID = %s, want account", c.GetID())
	}
	if got := c.RedirectURIs(); !slices.Equal(got, []string{"https://auth.example.com/account/callback"}) {
		t.Errorf("RedirectURIs = %v", got)
	}
	if !slices.Equal(c.GrantTypes(), []oidc.GrantType{oidc.GrantTypeCode}) {
		t.Errorf("GrantTypes = %v, want the code grant only", c.GrantTypes())
	}
	if len(c.Audience()) != 0 {
		t.Errorf("Audience = %v, want empty", c.Audience())
	}
	if c.AuthMethod() != oidc.AuthMethodBasic {
		t.Errorf("AuthMethod = %v, want basic", c.AuthMethod())
	}
	if c.ApplicationType() != op.ApplicationTypeWeb {
		t.Errorf("ApplicationType = %v, want web", c.ApplicationType())
	}
	if c.CheckSecret("") {
		t.Error("empty secret accepted")
	}
}

func TestAddAccountClientTwice(t *testing.T) {
	reg := loadProduction(t)
	if err := reg.AddAccountClient("https://auth.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := reg.AddAccountClient("https://auth.example.com"); err == nil {
		t.Fatal("second call: expected an error")
	}
}

func TestAccountIDTaken(t *testing.T) {
	reg, err := Load(writeFile(t, `
clients:
  - id: account
    type: public
    redirect_uris: [https://a.example/cb]
`), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	err = reg.AddAccountClient("https://auth.example.com")
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), `"account"`) {
		t.Errorf("error %q does not name the reserved ID", err)
	}
}

func TestAccountNotInOrigins(t *testing.T) {
	reg := loadProduction(t)
	if err := reg.AddAccountClient("https://auth.example.com"); err != nil {
		t.Fatal(err)
	}
	if reg.AllowedOrigin("https://auth.example.com") {
		t.Error("issuer origin allowed")
	}
}
