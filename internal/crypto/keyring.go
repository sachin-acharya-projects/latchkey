package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// Signing algorithms (JOSE names).
const (
	ES256 = "ES256" // default: small, fast
	RS256 = "RS256" // for older apps that only understand RSA
)

// Key states. "next" keys are published in JWKS before they sign anything,
// so apps that cache JWKS already know them when they become active.
// "retired" keys stop signing but stay published until tokens they signed
// have expired.
const (
	StateNext    = "next"
	StateActive  = "active"
	StateRetired = "retired"
)

// SigningKey is one key of the ring.
type SigningKey struct {
	KID         string
	Alg         string
	State       string
	Private     crypto.Signer
	CreatedAt   time.Time
	ActivatedAt *time.Time
	RetireAfter *time.Time // retired keys are deleted after this
}

// GenerateKey creates a new key in the "next" state.
func GenerateKey(alg string, now time.Time) (*SigningKey, error) {
	var priv crypto.Signer
	var err error
	switch alg {
	case ES256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case RS256:
		priv, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return nil, fmt.Errorf("crypto: unsupported signing algorithm %q", alg)
	}
	if err != nil {
		return nil, err
	}
	k := &SigningKey{Alg: alg, State: StateNext, Private: priv, CreatedAt: now.UTC()}
	k.KID, err = thumbprint(priv.Public())
	return k, err
}

// MarshalPrivate encodes the private key as PKCS#8 DER (encrypt before storing).
func (k *SigningKey) MarshalPrivate() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.Private) }

// ParsePrivate decodes a PKCS#8 DER private key.
func ParsePrivate(der []byte) (crypto.Signer, error) {
	p, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	s, ok := p.(crypto.Signer)
	if !ok {
		return nil, errors.New("crypto: stored key cannot sign")
	}
	return s, nil
}

// JWK is a public key in JSON Web Key form.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// PublicJWK returns the key's public half.
func (k *SigningKey) PublicJWK() JWK {
	j, _ := publicJWK(k.Private.Public())
	j.Kid, j.Alg, j.Use = k.KID, k.Alg, "sig"
	return j
}

func publicJWK(pub crypto.PublicKey) (JWK, error) {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		ecdh, err := p.ECDH()
		if err != nil {
			return JWK{}, err
		}
		raw := ecdh.Bytes() // 0x04 || X || Y
		size := (len(raw) - 1) / 2
		return JWK{Kty: "EC", Crv: "P-256", X: b64(raw[1 : 1+size]), Y: b64(raw[1+size:])}, nil
	case *rsa.PublicKey:
		return JWK{Kty: "RSA", N: b64(p.N.Bytes()), E: b64(big.NewInt(int64(p.E)).Bytes())}, nil
	}
	return JWK{}, fmt.Errorf("crypto: unsupported public key %T", pub)
}

// thumbprint is the RFC 7638 JWK thumbprint, used as the key id.
func thumbprint(pub crypto.PublicKey) (string, error) {
	j, err := publicJWK(pub)
	if err != nil {
		return "", err
	}
	var canon string
	switch j.Kty {
	case "EC":
		canon = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, j.Crv, j.X, j.Y)
	case "RSA":
		canon = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, j.E, j.N)
	}
	sum := sha256.Sum256([]byte(canon))
	return b64(sum[:]), nil
}

// RotationPolicy says how keys rotate.
type RotationPolicy struct {
	Alg         string        // algorithm for new keys
	Lifetime    time.Duration // how long a key stays active (default 30 days)
	PrePublish  time.Duration // minimum time a "next" key is published before use (default 7 days)
	MaxTokenTTL time.Duration // longest-lived token a key signs (default 24h); retired keys stay this long
}

func (p RotationPolicy) withDefaults() RotationPolicy {
	if p.Alg == "" {
		p.Alg = ES256
	}
	if p.Lifetime == 0 {
		p.Lifetime = 30 * 24 * time.Hour
	}
	if p.PrePublish == 0 {
		p.PrePublish = 7 * 24 * time.Hour
	}
	if p.MaxTokenTTL == 0 {
		p.MaxTokenTTL = 24 * time.Hour
	}
	return p
}

// Plan is what Rotate decided; the caller persists it.
type Plan struct {
	Create  []*SigningKey // new keys to insert
	Changed []*SigningKey // existing keys whose state/times changed
	Delete  []string      // kids of expired retired keys
}

// Empty reports whether nothing needs to happen.
func (p Plan) Empty() bool { return len(p.Create)+len(p.Changed)+len(p.Delete) == 0 }

// Rotate computes the changes that bring the ring to a healthy state at now:
// exactly one active key, one published next key, and no expired retired keys.
// It mutates the keys it returns in Changed.
func Rotate(keys []*SigningKey, now time.Time, pol RotationPolicy) (Plan, error) {
	pol = pol.withDefaults()
	now = now.UTC()
	var plan Plan
	var active, next *SigningKey
	for _, k := range keys {
		switch k.State {
		case StateActive:
			if active == nil || k.ActivatedAt != nil && active.ActivatedAt != nil && k.ActivatedAt.After(*active.ActivatedAt) {
				active = k
			}
		case StateNext:
			if next == nil || k.CreatedAt.Before(next.CreatedAt) {
				next = k
			}
		case StateRetired:
			if k.RetireAfter != nil && now.After(*k.RetireAfter) {
				plan.Delete = append(plan.Delete, k.KID)
			}
		}
	}
	retire := func(k *SigningKey) {
		k.State = StateRetired
		ra := now.Add(pol.MaxTokenTTL)
		k.RetireAfter = &ra
		plan.Changed = append(plan.Changed, k)
	}
	activate := func(k *SigningKey) {
		k.State = StateActive
		t := now
		k.ActivatedAt = &t
		plan.Changed = append(plan.Changed, k)
	}
	var cur *SigningKey // the key that will be active after this plan
	switch {
	case active == nil && next != nil:
		activate(next) // first start after a crash, or the active key was lost
		cur, next = next, nil
	case active == nil:
		k, err := GenerateKey(pol.Alg, now)
		if err != nil {
			return Plan{}, err
		}
		k.State = StateActive
		t := now
		k.ActivatedAt = &t
		plan.Create = append(plan.Create, k)
		cur = k
	case active.ActivatedAt != nil && now.Sub(*active.ActivatedAt) >= pol.Lifetime &&
		next != nil && now.Sub(next.CreatedAt) >= pol.PrePublish:
		retire(active)
		activate(next)
		cur, next = next, nil
	default:
		cur = active
	}
	// There must be exactly one active key; retire any extra ones.
	for _, k := range keys {
		if k.State == StateActive && k != cur {
			retire(k)
		}
	}
	if next == nil {
		k, err := GenerateKey(pol.Alg, now)
		if err != nil {
			return Plan{}, err
		}
		plan.Create = append(plan.Create, k)
	}
	return plan, nil
}
