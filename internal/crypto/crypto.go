// Package crypto holds Latchkey's key handling: sub-keys derived from the
// master key, authenticated encryption for secrets at rest, random tokens,
// and signing keys with rotation (docs/11-security.md).
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// Purposes for derived sub-keys. Each purpose gets an independent key, so a
// leak in one use cannot be replayed in another.
const (
	PurposeSecrets  = "secrets-at-rest" // client secrets, SCIM tokens, private keys
	PurposeCookies  = "cookies"         // signed/encrypted cookies
	PurposeFlow     = "login-flow"      // login state machine cookie
	PurposePairwise = "pairwise-subject"
	PurposeOIDC     = "oidc-tokens" // encrypts opaque OIDC access tokens
)

// Derive returns a 32-byte sub-key for purpose using HKDF-SHA256.
func Derive(master []byte, purpose string) ([]byte, error) {
	if len(master) < 32 {
		return nil, errors.New("crypto: master key must be at least 32 bytes")
	}
	return hkdf.Key(sha256.New, master, []byte("latchkey"), "latchkey/v1/"+purpose, 32)
}

// Box encrypts and decrypts secrets with AES-256-GCM.
//
// Ciphertext layout: version(1)=1 | key id(4) | nonce(12) | sealed data.
// The key id lets old ciphertexts be opened after the master key rotates:
// pass the previous keys as fallbacks. The associated data binds a
// ciphertext to where it is stored (e.g. "oauth_client:<id>"), so it cannot
// be copied into another row and decrypted there.
type Box struct {
	current keyEntry
	old     []keyEntry
}

type keyEntry struct {
	id   [4]byte
	aead cipher.AEAD
}

func newEntry(key []byte) (keyEntry, error) {
	if len(key) != 32 {
		return keyEntry{}, errors.New("crypto: box key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return keyEntry{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return keyEntry{}, err
	}
	sum := sha256.Sum256(append([]byte("latchkey key id\x00"), key...))
	var id [4]byte
	copy(id[:], sum[:4])
	return keyEntry{id: id, aead: aead}, nil
}

// NewBox returns a Box that seals with current and can open with current
// or any of old.
func NewBox(current []byte, old ...[]byte) (*Box, error) {
	c, err := newEntry(current)
	if err != nil {
		return nil, err
	}
	b := &Box{current: c}
	for _, k := range old {
		e, err := newEntry(k)
		if err != nil {
			return nil, err
		}
		b.old = append(b.old, e)
	}
	return b, nil
}

const boxVersion = 1

// ErrDecrypt is returned for any ciphertext that cannot be opened.
var ErrDecrypt = errors.New("crypto: cannot decrypt (wrong key, wrong context or corrupted data)")

// Seal encrypts plaintext bound to context.
func (b *Box) Seal(plaintext []byte, context string) []byte {
	nonce := make([]byte, b.current.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	out := make([]byte, 0, 1+4+len(nonce)+len(plaintext)+b.current.aead.Overhead())
	out = append(out, boxVersion)
	out = append(out, b.current.id[:]...)
	out = append(out, nonce...)
	return b.current.aead.Seal(out, nonce, plaintext, []byte(context))
}

// Open decrypts a ciphertext produced by Seal with the same context.
func (b *Box) Open(ciphertext []byte, context string) ([]byte, error) {
	if len(ciphertext) < 1+4+12+16 || ciphertext[0] != boxVersion {
		return nil, ErrDecrypt
	}
	var id [4]byte
	copy(id[:], ciphertext[1:5])
	for _, e := range append([]keyEntry{b.current}, b.old...) {
		if e.id != id {
			continue
		}
		ns := e.aead.NonceSize()
		if len(ciphertext) < 5+ns+e.aead.Overhead() {
			return nil, ErrDecrypt
		}
		pt, err := e.aead.Open(nil, ciphertext[5:5+ns], ciphertext[5+ns:], []byte(context)) //nolint:gosec // length checked just above
		if err != nil {
			return nil, ErrDecrypt
		}
		return pt, nil
	}
	return nil, ErrDecrypt
}

// NeedsRewrap reports whether a ciphertext was sealed with an old key and
// should be re-encrypted with the current one.
func (b *Box) NeedsRewrap(ciphertext []byte) bool {
	return len(ciphertext) >= 5 && [4]byte(ciphertext[1:5]) != b.current.id
}

// Token returns a random URL-safe token with a recognizable prefix (so
// secret scanners can find leaked ones), e.g. Token("lks_", 32).
func Token(prefix string, nbytes int) string {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns the value to store for a high-entropy token (sessions,
// codes, refresh tokens). Such tokens need no slow hash; SHA-256 prevents a
// database leak from yielding usable tokens.
func HashToken(token string) []byte {
	h := sha256.Sum256([]byte("latchkey token v1\x00" + token))
	return h[:]
}

// PairwiseSubject returns a stable per-app user identifier that cannot be
// correlated across apps (OIDC pairwise "sub", LDAP entryUUID).
func PairwiseSubject(key []byte, appID, userID string) string {
	m := hkdfMAC(key, appID+"\x00"+userID)
	return fmt.Sprintf("%x-%x-%x-%x-%x", m[0:4], m[4:6], m[6:8], m[8:10], m[10:16])
}

func hkdfMAC(key []byte, msg string) []byte {
	out, _ := hkdf.Key(sha256.New, key, nil, msg, 16)
	return out
}
