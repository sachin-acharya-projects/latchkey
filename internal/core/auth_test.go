package core

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authn"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
)

func newAuth(t *testing.T) (*env, *Auth, *time.Time) {
	e := setup(t)
	box, _ := lkcrypto.NewBox(bytes.Repeat([]byte{5}, 32))
	a := NewAuth(e.st, e.svc, box, AuthConfig{Argon2: authn.Argon2Params{Memory: 1024, Time: 1, Threads: 1}})
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	e.st.SetClock(func() time.Time { return now }) // one clock for the whole test
	return e, a, &now
}

func TestPasswordLoginAndThrottling(t *testing.T) {
	e, a, now := newAuth(t)
	u := must[User](t)(e.svc.CreateUser(ctx, e.a, NewUser{Username: "alice"}))
	wantFieldErr(t, a.SetPassword(ctx, e.a, u.ID, "short", false), "password")
	wantFieldErr(t, a.SetPassword(ctx, e.a, u.ID, "alice-is-great", false), "password")
	if err := a.SetPassword(ctx, e.a, u.ID, "correct horse battery", false); err != nil {
		t.Fatal(err)
	}
	home, attacker := Actor{ID: "anon", IP: "192.168.1.5"}, Actor{ID: "anon", IP: "203.0.113.66"}

	step, err := a.PasswordLogin(ctx, home, "ALICE", "correct horse battery")
	if err != nil || step.UserID != u.ID || len(step.SecondFactors) != 0 {
		t.Fatalf("login: %+v %v", step, err)
	}
	for _, c := range []struct{ user, pw string }{{"alice", "wrong password!"}, {"nobody", "whatever12345"}} {
		if _, err := a.PasswordLogin(ctx, home, c.user, c.pw); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("%s: want invalid credentials, got %v", c.user, err)
		}
	}

	// An attacker guessing from one IP gets slowed down hard...
	for failures := 0; failures < 12; {
		_, err := a.PasswordLogin(ctx, attacker, "alice", "guess-guess-guess")
		var wait *ThrottledError
		if errors.As(err, &wait) {
			*now = now.Add(wait.RetryAfter) // a real attacker has to wait too
			continue
		}
		failures++
	}
	var th *ThrottledError
	if _, err := a.PasswordLogin(ctx, attacker, "alice", "correct horse battery"); !errors.As(err, &th) {
		t.Fatalf("attacker should be throttled even with the right password, got %v", err)
	}
	// ...while the owner is only briefly delayed from home (soft account limit).
	if _, err := a.PasswordLogin(ctx, home, "alice", "correct horse battery"); !errors.As(err, &th) || th.RetryAfter > time.Minute {
		t.Fatalf("owner should wait at most a minute, got %v", err)
	}
	*now = now.Add(61 * time.Second)
	if _, err := a.PasswordLogin(ctx, home, "alice", "correct horse battery"); err != nil {
		t.Fatalf("owner after short wait: %v", err)
	}
	if _, err := a.PasswordLogin(ctx, attacker, "alice", "correct horse battery"); !errors.As(err, &th) || th.RetryAfter < time.Minute {
		t.Fatalf("attacker's own IP+account limit must still apply (2^7 s after 12 failures), got %v", err)
	}

	// Disabled accounts cannot log in, with the same generic error.
	must[User](t)(e.svc.SetUserStatus(ctx, e.a, u.ID, "disabled", ""))
	if _, err := a.PasswordLogin(ctx, home, "alice", "correct horse battery"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled: %v", err)
	}
}

func TestTOTPRecoveryAndSessions(t *testing.T) {
	e, a, now := newAuth(t)
	u := must[User](t)(e.svc.CreateUser(ctx, e.a, NewUser{Username: "bob"}))
	if err := a.SetPassword(ctx, e.a, u.ID, "correct horse battery", false); err != nil {
		t.Fatal(err)
	}
	me := Actor{ID: "user:" + u.ID, IP: "192.168.1.9"}

	enr, err := a.BeginTOTP(ctx, u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if step, _ := a.PasswordLogin(ctx, me, "bob", "correct horse battery"); len(step.SecondFactors) != 0 {
		t.Fatal("unconfirmed TOTP must not be required at login")
	}
	if _, err := a.ConfirmTOTP(ctx, me, u.ID, enr.CredentialID, "000000"); !IsValidation(err) {
		t.Fatalf("wrong confirmation code: %v", err)
	}
	codes, err := a.ConfirmTOTP(ctx, me, u.ID, enr.CredentialID, authn.TOTPCodeAt(enr.Secret, *now))
	if err != nil || len(codes) != 10 {
		t.Fatalf("confirm: %d codes, %v", len(codes), err)
	}
	step, _ := a.PasswordLogin(ctx, me, "bob", "correct horse battery")
	if len(step.SecondFactors) != 2 {
		t.Fatalf("second factors: %v", step.SecondFactors)
	}
	*now = now.Add(30 * time.Second) // the enrollment code's step is used up
	code := authn.TOTPCodeAt(enr.Secret, *now)
	if m, err := a.VerifySecondFactor(ctx, me, u.ID, code); err != nil || m != "otp" {
		t.Fatalf("totp: %v", err)
	}
	if _, err := a.VerifySecondFactor(ctx, me, u.ID, code); !errors.Is(err, ErrInvalidCode) {
		t.Fatal("replayed TOTP code accepted")
	}
	if _, err := a.VerifySecondFactor(ctx, me, u.ID, codes[3]); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if _, err := a.VerifySecondFactor(ctx, me, u.ID, codes[3]); !errors.Is(err, ErrInvalidCode) {
		t.Fatal("recovery code reused")
	}

	// Sessions.
	s, token, err := a.CreateSession(ctx, me, NewSession{UserID: u.ID, AMR: []string{"pwd", "otp"}})
	if err != nil || s.ACR != "silver" {
		t.Fatalf("session: %+v %v", s, err)
	}
	if got, err := a.LookupSession(ctx, token); err != nil || got.ID != s.ID {
		t.Fatalf("lookup: %v", err)
	}
	if _, err := a.LookupSession(ctx, token+"x"); !errors.Is(err, ErrNoSession) {
		t.Fatal("tampered token accepted")
	}
	*now = now.Add(25 * time.Hour) // idle timeout (24h) passed
	if _, err := a.LookupSession(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatal("idle session should expire")
	}
	_, token2, _ := a.CreateSession(ctx, me, NewSession{UserID: u.ID, AMR: []string{"pwd"}, Remember: true})
	*now = now.Add(10 * 24 * time.Hour)
	if _, err := a.LookupSession(ctx, token2); err != nil {
		t.Fatalf("remember-me session unused for 10 days should still be valid (30-day limit): %v", err)
	}
	*now = now.Add(21 * 24 * time.Hour)
	if _, err := a.LookupSession(ctx, token2); !errors.Is(err, ErrNoSession) {
		t.Fatal("remember-me session must end after 30 days")
	}
	// Revocation and "sign out everywhere".
	s3, token3, _ := a.CreateSession(ctx, me, NewSession{UserID: u.ID, AMR: []string{"pwd"}})
	_, token4, _ := a.CreateSession(ctx, me, NewSession{UserID: u.ID, AMR: []string{"pwd"}})
	if n, err := a.SignOutEverywhere(ctx, me, u.ID, s3.ID); err != nil || n != 1 {
		t.Fatalf("sign out everywhere: %d %v", n, err)
	}
	if _, err := a.LookupSession(ctx, token4); !errors.Is(err, ErrNoSession) {
		t.Fatal("other session should be revoked")
	}
	if _, err := a.LookupSession(ctx, token3); err != nil {
		t.Fatal("current session should be kept")
	}
	// An admin password reset ends every session.
	if err := a.SetPassword(ctx, e.a, u.ID, "another good passphrase", true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.LookupSession(ctx, token3); !errors.Is(err, ErrNoSession) {
		t.Fatal("admin reset must revoke sessions")
	}
}
