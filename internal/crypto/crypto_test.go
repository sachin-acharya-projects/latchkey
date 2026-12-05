package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestDerive(t *testing.T) {
	a, _ := Derive(key(1), PurposeSecrets)
	b, _ := Derive(key(1), PurposeCookies)
	c, _ := Derive(key(1), PurposeSecrets)
	if bytes.Equal(a, b) || !bytes.Equal(a, c) || len(a) != 32 {
		t.Fatal("derived keys must be per-purpose and deterministic")
	}
	if _, err := Derive([]byte("short"), PurposeSecrets); err == nil {
		t.Fatal("short master key accepted")
	}
}

func TestBox(t *testing.T) {
	old, _ := NewBox(key(1))
	ct := old.Seal([]byte("client-secret"), "oauth_client:abc")
	if pt, err := old.Open(ct, "oauth_client:abc"); err != nil || string(pt) != "client-secret" {
		t.Fatalf("round trip: %q %v", pt, err)
	}
	if _, err := old.Open(ct, "oauth_client:xyz"); !errors.Is(err, ErrDecrypt) {
		t.Fatal("ciphertext must be bound to its context")
	}
	tampered := bytes.Clone(ct)
	tampered[len(tampered)-1] ^= 1
	if _, err := old.Open(tampered, "oauth_client:abc"); !errors.Is(err, ErrDecrypt) {
		t.Fatal("tampering not detected")
	}
	if bytes.Equal(old.Seal([]byte("x"), "c"), old.Seal([]byte("x"), "c")) {
		t.Fatal("nonces must differ")
	}
	// Master key rotation: new box still opens old ciphertexts.
	rotated, _ := NewBox(key(2), key(1))
	if pt, err := rotated.Open(ct, "oauth_client:abc"); err != nil || string(pt) != "client-secret" {
		t.Fatalf("old ciphertext after rotation: %v", err)
	}
	if !rotated.NeedsRewrap(ct) || rotated.NeedsRewrap(rotated.Seal([]byte("x"), "c")) {
		t.Fatal("NeedsRewrap")
	}
	other, _ := NewBox(key(3))
	if _, err := other.Open(ct, "oauth_client:abc"); !errors.Is(err, ErrDecrypt) {
		t.Fatal("wrong key accepted")
	}
	if _, err := other.Open([]byte{1, 2}, "c"); !errors.Is(err, ErrDecrypt) {
		t.Fatal("short input")
	}
}

func TestTokens(t *testing.T) {
	a, b := Token("lks_", 32), Token("lks_", 32)
	if a == b || !strings.HasPrefix(a, "lks_") || len(a) != 4+43 {
		t.Fatalf("token %q", a)
	}
	if bytes.Equal(HashToken(a), HashToken(b)) || !bytes.Equal(HashToken(a), HashToken(a)) {
		t.Fatal("hash")
	}
	k := key(9)
	s1, s2 := PairwiseSubject(k, "app1", "u1"), PairwiseSubject(k, "app2", "u1")
	if s1 == s2 || s1 != PairwiseSubject(k, "app1", "u1") || len(s1) != 36 {
		t.Fatalf("pairwise %s %s", s1, s2)
	}
}
