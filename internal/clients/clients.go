// Package clients reads the OIDC client file of auth-server.
package clients

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.yaml.in/yaml/v3"
)

const (
	typePublic       = "public"
	typeConfidential = "confidential"

	// clientMyPlayer gets the email claim in its ID token.
	clientMyPlayer = "my-player"
)

type fileClient struct {
	ID                     string   `yaml:"id"`
	Type                   string   `yaml:"type"`
	SecretEnv              string   `yaml:"secret_env"`
	RedirectURIs           []string `yaml:"redirect_uris"`
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	Audience               []string `yaml:"audience"`
	Refresh                bool     `yaml:"refresh"`
}

type file struct {
	Clients []fileClient `yaml:"clients"`
}

// Registry holds the clients of the client file.
type Registry struct {
	clients    map[string]*Client
	origins    map[string]struct{}
	formAction []string
}

// Load reads the client file at path. getenv gives the values of secret_env.
func Load(path string, getenv func(string) string) (*Registry, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path comes from the server config
	if err != nil {
		return nil, fmt.Errorf("clients: %w", err)
	}
	var f file
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("clients: %s: %w", path, err)
	}

	r := &Registry{clients: map[string]*Client{}, origins: map[string]struct{}{}}
	formAction := map[string]struct{}{}
	for _, fc := range f.Clients {
		if _, dup := r.clients[fc.ID]; dup {
			return nil, fmt.Errorf("clients: duplicate id %q", fc.ID)
		}
		c, err := newClient(fc, getenv)
		if err != nil {
			return nil, fmt.Errorf("clients: %s: %w", fc.ID, err)
		}
		r.clients[fc.ID] = c
		for _, uri := range fc.RedirectURIs {
			u, _ := url.Parse(uri)
			if u.Scheme == "http" || u.Scheme == "https" {
				formAction[u.Scheme+"://"+u.Host] = struct{}{}
			} else {
				formAction[u.Scheme+":"] = struct{}{}
			}
		}
		if fc.Type == typePublic {
			for _, uri := range fc.RedirectURIs {
				u, _ := url.Parse(uri)
				if u.Scheme == "http" || u.Scheme == "https" {
					r.origins[u.Scheme+"://"+u.Host] = struct{}{}
				}
			}
		}
	}
	r.formAction = slices.Sorted(maps.Keys(formAction))
	return r, nil
}

func newClient(fc fileClient, getenv func(string) string) (*Client, error) {
	c := &Client{
		id:                     fc.ID,
		redirectURIs:           fc.RedirectURIs,
		postLogoutRedirectURIs: fc.PostLogoutRedirectURIs,
		audience:               fc.Audience,
		refresh:                fc.Refresh,
	}
	switch fc.Type {
	case typePublic:
		if fc.SecretEnv != "" {
			return nil, errors.New("a public client must not have secret_env")
		}
	case typeConfidential:
		if fc.SecretEnv == "" {
			return nil, errors.New("a confidential client needs secret_env")
		}
		c.secret = getenv(fc.SecretEnv)
		if c.secret == "" {
			return nil, fmt.Errorf("%s is empty", fc.SecretEnv)
		}
		c.confidential = true
	default:
		return nil, fmt.Errorf("type %q is not public or confidential", fc.Type)
	}
	if len(fc.RedirectURIs) == 0 {
		return nil, errors.New("no redirect_uris")
	}
	for _, uri := range fc.RedirectURIs {
		if err := checkRedirectURI(uri); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// checkRedirectURI accepts https, custom schemes, and http only on localhost.
func checkRedirectURI(uri string) error {
	u, err := url.Parse(uri)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("redirect URI %q is not absolute", uri)
	}
	if u.Scheme == "http" && !isLocalhost(u.Hostname()) {
		return fmt.Errorf("redirect URI %q uses http on a host that is not localhost", uri)
	}
	return nil
}

func isLocalhost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Get returns the client with the given ID.
func (r *Registry) Get(id string) (*Client, bool) {
	c, ok := r.clients[id]
	return c, ok
}

// AllowedOrigin reports whether origin is the scheme, host and port of an
// http or https redirect URI of a public client.
func (r *Registry) AllowedOrigin(origin string) bool {
	_, ok := r.origins[origin]
	return ok
}

// FormActionSources returns the sorted CSP form-action sources of all
// redirect URIs: the origin of an http or https URI, else "<scheme>:".
func (r *Registry) FormActionSources() []string {
	return r.formAction
}

// AccountClientID is the ID of the built-in client of the sessions page.
const AccountClientID = "account"

// AddAccountClient adds the confidential client of the sessions page, with
// the redirect URI <issuer>/account/callback. Its secret is random and is
// not kept anywhere, so nobody can use the token endpoint for it: the page
// reads the result of the login from the database.
func (r *Registry) AddAccountClient(issuer string) error {
	if _, taken := r.clients[AccountClientID]; taken {
		return fmt.Errorf("clients: id %q is reserved for the sessions page", AccountClientID)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	r.clients[AccountClientID] = &Client{
		id:           AccountClientID,
		confidential: true,
		secret:       base64.RawURLEncoding.EncodeToString(secret),
		redirectURIs: []string{issuer + "/account/callback"},
	}
	return nil
}

// Client implements op.Client.
type Client struct {
	id                     string
	confidential           bool
	secret                 string
	redirectURIs           []string
	postLogoutRedirectURIs []string
	audience               []string
	refresh                bool
}

var _ op.Client = (*Client)(nil)

func (c *Client) GetID() string                    { return c.id }
func (c *Client) RedirectURIs() []string           { return c.redirectURIs }
func (c *Client) PostLogoutRedirectURIs() []string { return c.postLogoutRedirectURIs }

func (c *Client) ApplicationType() op.ApplicationType {
	if c.confidential {
		return op.ApplicationTypeWeb
	}
	return op.ApplicationTypeNative
}

func (c *Client) AuthMethod() oidc.AuthMethod {
	if c.confidential {
		return oidc.AuthMethodBasic
	}
	return oidc.AuthMethodNone
}

func (c *Client) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}

func (c *Client) GrantTypes() []oidc.GrantType {
	if c.refresh {
		return []oidc.GrantType{oidc.GrantTypeCode, oidc.GrantTypeRefreshToken}
	}
	return []oidc.GrantType{oidc.GrantTypeCode}
}

func (c *Client) LoginURL(id string) string {
	return "/login?authRequestID=" + url.QueryEscape(id)
}

func (c *Client) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeJWT }
func (c *Client) IDTokenLifetime() time.Duration      { return 10 * time.Minute }
func (c *Client) DevMode() bool                       { return false }
func (c *Client) ClockSkew() time.Duration            { return 0 }

// IsScopeAllowed is called only for scopes that are not standard.
func (c *Client) IsScopeAllowed(string) bool { return false }

func (c *Client) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return func(scopes []string) []string { return scopes }
}

func (c *Client) IDTokenUserinfoClaimsAssertion() bool { return c.id == clientMyPlayer }

// Audience returns the API audiences of the client from the client file.
func (c *Client) Audience() []string { return c.audience }

// CheckSecret compares secret with the client secret in constant time.
// A public client has no secret and always gives false.
func (c *Client) CheckSecret(secret string) bool {
	if c.secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.secret), []byte(secret)) == 1
}
