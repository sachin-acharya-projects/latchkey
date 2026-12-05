package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// APIKey is the domain view of an API key.
type APIKey = store.APIKey

// API key format: lkk_<12-char prefix>_<43-char secret> (base64url).
const apiKeyTag = "lkk_"

// ErrBadAPIKey covers every reason a presented key is not accepted; callers
// must not reveal which one applied.
var ErrBadAPIKey = errors.New("invalid API key")

func randomB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashSecret(secret string) []byte {
	h := sha256.Sum256([]byte("latchkey api key v1\x00" + secret))
	return h[:]
}

// NewAPIKey is the input for CreateAPIKey.
type NewAPIKey struct {
	Owner  string   // user:<id> | sa:<slug>
	Name   string   // what it is for, e.g. "admin panel", "backup script"
	Scopes []string // optional action globs (e.g. "latchkey:*.read"); empty = limited only by policy
	TTL    time.Duration
}

// CreateAPIKey issues a key and returns it with the plaintext token, which
// is shown once and never stored.
func (s *Service) CreateAPIKey(ctx context.Context, a Actor, in NewAPIKey) (APIKey, string, error) {
	var c checker
	if in.Name == "" {
		c.add("name", "is required (say what the key is for)")
	}
	if in.TTL < 0 {
		c.add("ttl", "must not be negative")
	}
	for i, sc := range in.Scopes {
		if !strings.Contains(sc, ":") {
			c.add("scopes["+itoa(i)+"]", "%q must be an action pattern like latchkey:users.read or latchkey:*", sc)
		}
	}
	prefix := randomB64(9) // 12 chars
	secret := randomB64(32)
	k := APIKey{RealmID: s.realm, Owner: in.Owner, Name: in.Name, Prefix: prefix, SecretHash: hashSecret(secret), Scopes: in.Scopes, CreatedBy: a.ID}
	if in.TTL > 0 {
		exp := time.Now().Add(in.TTL)
		k.ExpiresAt = &exp
	}
	err := s.do(ctx, a, change{action: "api_key.created", targetType: "api_key", targetID: func() string { return k.ID },
		data: func() map[string]any { return map[string]any{"owner": in.Owner, "name": in.Name, "prefix": prefix} }},
		func(q *store.Queries) error {
			s.checkPrincipal(ctx, q, &c, "owner", in.Owner)
			if strings.HasPrefix(in.Owner, "group:") {
				c.add("owner", "keys belong to a user or service account, not a group")
			}
			if err := c.err(); err != nil {
				return err
			}
			return q.CreateAPIKey(ctx, &k)
		})
	if err != nil {
		return APIKey{}, "", err
	}
	return k, apiKeyTag + prefix + "_" + secret, nil
}

// RevokeAPIKey revokes a key by id.
func (s *Service) RevokeAPIKey(ctx context.Context, a Actor, id string) error {
	return s.do(ctx, a, change{action: "api_key.revoked", targetType: "api_key", targetID: func() string { return id }},
		func(q *store.Queries) error { return q.RevokeAPIKey(ctx, s.realm, id) })
}

// ListAPIKeys lists keys (optionally of one owner).
func (s *Service) ListAPIKeys(ctx context.Context, owner string) ([]APIKey, error) {
	return s.st.Q().ListAPIKeys(ctx, s.realm, owner)
}

// AuthenticateAPIKey checks a presented token and returns the key. It fails
// with ErrBadAPIKey for unknown, wrong, revoked or expired keys, and for
// keys whose owner is disabled or gone.
func (s *Service) AuthenticateAPIKey(ctx context.Context, token string) (APIKey, error) {
	rest, ok := strings.CutPrefix(token, apiKeyTag)
	if !ok || len(rest) < 14 {
		return APIKey{}, ErrBadAPIKey
	}
	prefix, secret := rest[:12], rest[13:]
	if rest[12] != '_' {
		return APIKey{}, ErrBadAPIKey
	}
	q := s.st.Q()
	k, err := q.GetAPIKeyByPrefix(ctx, prefix)
	if err != nil {
		// Spend similar time on unknown prefixes.
		_ = subtle.ConstantTimeCompare(hashSecret(secret), make([]byte, sha256.Size))
		return APIKey{}, ErrBadAPIKey
	}
	if subtle.ConstantTimeCompare(hashSecret(secret), k.SecretHash) != 1 || k.RealmID != s.realm ||
		k.RevokedAt != nil || (k.ExpiresAt != nil && time.Now().After(*k.ExpiresAt)) {
		return APIKey{}, ErrBadAPIKey
	}
	typ, id, _ := strings.Cut(k.Owner, ":")
	switch typ {
	case "user":
		u, err := q.GetUser(ctx, s.realm, id)
		if err != nil || u.Status != "active" {
			return APIKey{}, ErrBadAPIKey
		}
	case "sa":
		sa, err := q.GetServiceAccountBySlug(ctx, s.realm, id)
		if err != nil || sa.Disabled {
			return APIKey{}, ErrBadAPIKey
		}
	default:
		return APIKey{}, ErrBadAPIKey
	}
	_ = q.TouchAPIKey(ctx, k.ID)
	return k, nil
}
