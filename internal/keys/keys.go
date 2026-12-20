// Package keys reads the auth-server signing keys from AUTH_SIGNING_KEYS.
package keys

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
)

// Set holds the signing keys. One key signs, all public keys go to the JWKS.
type Set struct {
	activeKID string
	active    ed25519.PrivateKey
	public    map[string]ed25519.PublicKey
}

// Parse reads all PKCS#8 Ed25519 PEM blocks in pemBlocks. activeKID selects
// the key that signs.
func Parse(pemBlocks, activeKID string) (*Set, error) {
	s := &Set{activeKID: activeKID, public: map[string]ed25519.PublicKey{}}
	rest := []byte(pemBlocks)
	for i := 1; ; i++ {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("keys: block %d: %w", i, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("keys: block %d is not an Ed25519 key", i)
		}
		pub := priv.Public().(ed25519.PublicKey)
		kid := KID(pub)
		if _, dup := s.public[kid]; dup {
			return nil, fmt.Errorf("keys: block %d repeats the key %s", i, kid)
		}
		s.public[kid] = pub
		if kid == activeKID {
			s.active = priv
		}
	}
	if len(s.public) == 0 {
		return nil, errors.New("keys: no PEM blocks")
	}
	if s.active == nil {
		return nil, fmt.Errorf("keys: no key has the active kid %q", activeKID)
	}
	return s, nil
}

// KID is the first 16 characters of the base64url SHA-256 of the public key.
func KID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:16]
}

// Active returns the kid and the private key that sign.
func (s *Set) Active() (kid string, key ed25519.PrivateKey) {
	return s.activeKID, s.active
}

// Public returns the public keys by kid.
func (s *Set) Public() map[string]ed25519.PublicKey {
	return s.public
}
