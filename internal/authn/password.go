// Package authn holds authentication primitives: password hashing, TOTP,
// recovery codes. Orchestration (throttling, sessions, storage) lives in core.
package authn

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the argon2id cost parameters. Defaults follow OWASP's
// recommendation band; each hash uses Memory KiB of RAM while it runs.
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
}

// DefaultArgon2 costs ~64 MiB and ~100–200 ms per hash on a small server.
var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Time: 2, Threads: 1}

// hashSlots bounds concurrent hashes so a burst of logins cannot exhaust
// memory (4 × 64 MiB worst case).
var hashSlots = make(chan struct{}, 4)

func acquire(ctx context.Context) error {
	select {
	case hashSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release() { <-hashSlots }

// Password rules (NIST SP 800-63B: length matters, composition rules don't).
const (
	MinPasswordLen = 10
	MaxPasswordLen = 256
)

// ErrWeakPassword wraps every password policy failure.
var ErrWeakPassword = errors.New("password not accepted")

// CheckPassword applies the password policy.
func CheckPassword(pw, username string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < MinPasswordLen:
		return fmt.Errorf("%w: use at least %d characters (a few random words work well)", ErrWeakPassword, MinPasswordLen)
	case n > MaxPasswordLen:
		return fmt.Errorf("%w: at most %d characters", ErrWeakPassword, MaxPasswordLen)
	case username != "" && strings.Contains(strings.ToLower(pw), strings.ToLower(username)):
		return fmt.Errorf("%w: it must not contain your username", ErrWeakPassword)
	case isCommon(pw):
		return fmt.Errorf("%w: it is on a list of commonly used passwords", ErrWeakPassword)
	}
	return nil
}

// HashPassword returns a PHC-format argon2id hash:
// $argon2id$v=19$m=65536,t=2,p=1$<salt>$<hash>
func HashPassword(ctx context.Context, pw string, p Argon2Params) (string, error) {
	if err := acquire(ctx); err != nil {
		return "", err
	}
	defer release()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, 32)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		enc.EncodeToString(salt), enc.EncodeToString(sum)), nil
}

// VerifyPassword checks pw against a PHC hash. needsRehash is true when the
// hash used weaker parameters than want, so callers can upgrade it.
func VerifyPassword(ctx context.Context, pw, phc string, want Argon2Params) (ok, needsRehash bool, err error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, false, errors.New("authn: unsupported password hash format")
	}
	var p Argon2Params
	var threads uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &threads); err != nil {
		return false, false, fmt.Errorf("authn: bad hash parameters: %w", err)
	}
	p.Threads = uint8(threads) //nolint:gosec // parsed from our own hash format
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[4])
	if err != nil {
		return false, false, err
	}
	expected, err := enc.DecodeString(parts[5])
	if err != nil {
		return false, false, err
	}
	if err := acquire(ctx); err != nil {
		return false, false, err
	}
	defer release()
	got := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, uint32(len(expected))) //nolint:gosec // 32 bytes
	ok = subtle.ConstantTimeCompare(got, expected) == 1
	return ok, ok && (p.Memory < want.Memory || p.Time < want.Time), nil
}

// DummyVerify spends the same time as a real verification. Call it when the
// user does not exist, so response times do not reveal which usernames exist.
func DummyVerify(ctx context.Context) {
	dummyOnce.Do(func() { dummyHash, _ = HashPassword(context.Background(), "dummy-password", DefaultArgon2) })
	_, _, _ = VerifyPassword(ctx, "dummy-password", dummyHash, DefaultArgon2)
}

var (
	dummyOnce sync.Once
	dummyHash string
)
