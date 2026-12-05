package authn

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var fast = Argon2Params{Memory: 1024, Time: 1, Threads: 1}

func TestPasswords(t *testing.T) {
	ctx := context.Background()
	h, err := HashPassword(ctx, "correct horse battery", fast)
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("%s %v", h, err)
	}
	if ok, _, _ := VerifyPassword(ctx, "correct horse battery", h, fast); !ok {
		t.Fatal("right password rejected")
	}
	if ok, _, _ := VerifyPassword(ctx, "correct horse battery!", h, fast); ok {
		t.Fatal("wrong password accepted")
	}
	if _, rehash, _ := VerifyPassword(ctx, "correct horse battery", h, DefaultArgon2); !rehash {
		t.Fatal("weak parameters should ask for a rehash")
	}
	if _, _, err := VerifyPassword(ctx, "x", "$bcrypt$nope", fast); err == nil {
		t.Fatal("unknown format accepted")
	}
	for pw, bad := range map[string]bool{"short": true, "password123": true, "my-sachin-pass": true,
		"correct horse battery": false, "दिनेश को पासवर्ड": false} {
		err := CheckPassword(pw, "sachin")
		if bad != errors.Is(err, ErrWeakPassword) {
			t.Errorf("CheckPassword(%q) = %v", pw, err)
		}
	}
}

func TestTOTP(t *testing.T) {
	// RFC 6238 Appendix B test vector (SHA-1 secret "12345678901234567890").
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	if c := TOTPCodeAt(secret, time.Unix(59, 0)); c != "287082" {
		t.Fatalf("RFC vector: %s", c)
	}
	if c := TOTPCodeAt(secret, time.Unix(1111111109, 0)); c != "081804" {
		t.Fatalf("RFC vector 2: %s", c)
	}
	now := time.Unix(1_800_000_000, 0)
	s := NewTOTPSecret()
	ok, step := VerifyTOTP(s, TOTPCodeAt(s, now), now, 0)
	if !ok {
		t.Fatal("current code rejected")
	}
	if ok, _ := VerifyTOTP(s, TOTPCodeAt(s, now), now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if ok, _ := VerifyTOTP(s, TOTPCodeAt(s, now.Add(-30*time.Second)), now, 0); !ok {
		t.Fatal("previous step should be tolerated (clock drift)")
	}
	if ok, _ := VerifyTOTP(s, TOTPCodeAt(s, now.Add(-90*time.Second)), now, 0); ok {
		t.Fatal("old code accepted")
	}
	if ok, _ := VerifyTOTP(s, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	if u := TOTPURI(s, "Latchkey", "sachin"); !strings.HasPrefix(u, "otpauth://totp/Latchkey:sachin?") || !strings.Contains(u, "secret="+s) {
		t.Fatal(u)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes := NewRecoveryCodes()
	if len(codes) != 10 || len(hashes) != 10 || len(codes[0]) != 14 {
		t.Fatalf("%v", codes)
	}
	if string(HashRecoveryCode(strings.ToUpper(strings.ReplaceAll(codes[0], "-", " ")))) != string(hashes[0]) {
		t.Fatal("codes must be accepted regardless of case, spaces or dashes")
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Fatal("duplicate code")
		}
		seen[c] = true
	}
}
