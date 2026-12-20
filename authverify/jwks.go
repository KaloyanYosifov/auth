package authverify

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const (
	refetchInterval = time.Minute
	maxJWKSBytes    = 1 << 20
)

// keySet caches the Ed25519 public keys of the JWKS by kid.
type keySet struct {
	url    string
	client *http.Client

	// fetchMu lets only one request fetch at a time.
	fetchMu sync.Mutex

	mu        sync.Mutex
	keys      map[string]ed25519.PublicKey
	loaded    bool
	nextFetch time.Time
}

func newKeySet(url string, client *http.Client) *keySet {
	return &keySet{url: url, client: client, keys: map[string]ed25519.PublicKey{}}
}

// key returns the key for kid. For an unknown kid it fetches the JWKS again,
// but at most once a minute. The first successful fetch does not start the
// wait, so that a key that comes right after the first fetch is found.
func (s *keySet) key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	if k, ok := s.cached(kid); ok {
		return k, nil
	}

	s.fetchMu.Lock()
	defer s.fetchMu.Unlock()

	// Another request can have fetched while this one waited.
	if k, ok := s.cached(kid); ok {
		return k, nil
	}

	s.mu.Lock()
	wasLoaded := s.loaded
	allowed := !time.Now().Before(s.nextFetch)
	s.mu.Unlock()
	if !allowed {
		return nil, fmt.Errorf("unknown kid %q", kid)
	}

	// The fetch does not stop when the client of this request goes away, so
	// that a closed connection cannot start the wait.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTimeout)
	defer cancel()
	keys, err := s.fetch(fetchCtx)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || wasLoaded {
		s.nextFetch = time.Now().Add(refetchInterval)
	}
	if err != nil {
		// Keep the old keys.
		return nil, err
	}
	s.keys = keys
	s.loaded = true
	if k, ok := s.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

func (s *keySet) cached(kid string) (ed25519.PublicKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[kid]
	return k, ok
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
}

func (s *keySet) fetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch jwks: status %d", resp.StatusCode)
	}

	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil {
		return nil, fmt.Errorf("parse jwks: %w", err)
	}
	return parseKeys(set.Keys)
}

// parseKeys keeps only OKP Ed25519 keys that have a kid.
func parseKeys(set []jwk) (map[string]ed25519.PublicKey, error) {
	keys := map[string]ed25519.PublicKey{}
	for _, k := range set {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(x)
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks has no Ed25519 keys")
	}
	return keys, nil
}
