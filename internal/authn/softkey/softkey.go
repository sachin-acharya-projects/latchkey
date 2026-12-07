// Package softkey is a software WebAuthn authenticator for tests: it makes
// real P-256 keys, "none" attestations and signed assertions, so the server
// is checked by the same verification code real phones and keys go through.
package softkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Key is one passkey held by the authenticator.
type Key struct {
	ID         []byte
	UserHandle []byte
	priv       *ecdsa.PrivateKey
	counter    uint32
}

// Authenticator holds passkeys for one relying party.
type Authenticator struct {
	RPID, Origin string
	Keys         []*Key
	// BackupEligible marks keys as synced passkeys (phone/password manager).
	BackupEligible bool
	// NoUserVerification simulates an authenticator without PIN/biometric.
	NoUserVerification bool
}

var b64 = base64.RawURLEncoding

func (a *Authenticator) flags(attested bool) byte {
	f := byte(0x01) // user present
	if !a.NoUserVerification {
		f |= 0x04
	}
	if a.BackupEligible {
		f |= 0x08 | 0x10
	}
	if attested {
		f |= 0x40
	}
	return f
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// Register answers a navigator.credentials.create() options document.
func (a *Authenticator) Register(optionsJSON []byte) ([]byte, error) {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			User      struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		return nil, err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	uh, err := b64.DecodeString(o.PublicKey.User.ID)
	if err != nil {
		return nil, fmt.Errorf("user id: %w", err)
	}
	k := &Key{ID: make([]byte, 32), UserHandle: uh, priv: priv}
	_, _ = rand.Read(k.ID)
	a.Keys = append(a.Keys, k)

	pub, _ := priv.PublicKey.ECDH()
	raw := pub.Bytes() // 0x04 || X || Y
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: raw[1:33], -3: raw[33:65]})
	if err != nil {
		return nil, err
	}
	rpHash := sha256.Sum256([]byte(a.RPID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags(true))
	auth = binary.BigEndian.AppendUint32(auth, 0)
	auth = append(auth, make([]byte, 16)...)                      // AAGUID
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(k.ID))) //nolint:gosec // 32-byte id
	auth = append(auth, k.ID...)
	auth = append(auth, cose...)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"id": b64.EncodeToString(k.ID), "rawId": b64.EncodeToString(k.ID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(clientData("webauthn.create", o.PublicKey.Challenge, a.Origin)),
			"attestationObject": b64.EncodeToString(att), "transports": []string{"internal"}}})
}

// Assert answers a navigator.credentials.get() options document with key k
// (nil = the first key).
func (a *Authenticator) Assert(optionsJSON []byte, k *Key) ([]byte, error) {
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		return nil, err
	}
	if k == nil {
		if len(a.Keys) == 0 {
			return nil, fmt.Errorf("no keys")
		}
		k = a.Keys[0]
	}
	k.counter++
	rpHash := sha256.Sum256([]byte(a.RPID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags(false))
	auth = binary.BigEndian.AppendUint32(auth, k.counter)
	cd := clientData("webauthn.get", o.PublicKey.Challenge, a.Origin)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"id": b64.EncodeToString(k.ID), "rawId": b64.EncodeToString(k.ID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64.EncodeToString(cd), "authenticatorData": b64.EncodeToString(auth),
			"signature": b64.EncodeToString(sig), "userHandle": b64.EncodeToString(k.UserHandle)}})
}

// SetCounter forces a key's signature counter (to simulate a cloned key).
func (k *Key) SetCounter(n uint32) { k.counter = n }
