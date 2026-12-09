package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
)

func newKeyPEM(t *testing.T) (string, string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	kid := base64.RawURLEncoding.EncodeToString(sum[:])[:16]
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), kid, priv
}

func TestParseTwoKeys(t *testing.T) {
	pem1, kid1, _ := newKeyPEM(t)
	pem2, kid2, priv2 := newKeyPEM(t)

	set, err := Parse(pem1+pem2, kid2)
	if err != nil {
		t.Fatal(err)
	}
	pub := set.Public()
	if len(pub) != 2 {
		t.Fatalf("got %d public keys, want 2", len(pub))
	}
	if _, ok := pub[kid1]; !ok {
		t.Errorf("no public key for kid %s", kid1)
	}
	if !pub[kid2].Equal(priv2.Public()) {
		t.Errorf("wrong public key for kid %s", kid2)
	}
	kid, key := set.Active()
	if kid != kid2 {
		t.Errorf("active kid = %s, want %s", kid, kid2)
	}
	if !key.Equal(priv2) {
		t.Error("active key is not the key of the active kid")
	}
}

func TestUnknownActiveKID(t *testing.T) {
	pem1, _, _ := newKeyPEM(t)
	if _, err := Parse(pem1, "unknown"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestNotEd25519(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	edPEM, kid, _ := newKeyPEM(t)

	if _, err := Parse(edPEM+rsaPEM, kid); err == nil {
		t.Fatal("expected an error")
	}
}

func TestDuplicateKey(t *testing.T) {
	pem1, kid, _ := newKeyPEM(t)
	if _, err := Parse(pem1+pem1, kid); err == nil {
		t.Fatal("expected an error")
	}
}

func TestNoBlocks(t *testing.T) {
	if _, err := Parse("", "kid"); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := Parse("not a pem block", "kid"); err == nil {
		t.Fatal("expected an error")
	}
}
