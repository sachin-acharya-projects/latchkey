package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authn"
	"github.com/sachin-acharya-projects/latchkey/internal/core/identity"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// AuthConfig tunes authentication (docs/06-authentication.md).
type AuthConfig struct {
	Argon2      authn.Argon2Params
	SessionTTL  time.Duration // absolute lifetime (default 7 days)
	IdleTTL     time.Duration // idle timeout (default 24 hours)
	RememberTTL time.Duration // absolute and idle lifetime with "remember me" (default 30 days)
	Issuer      string        // shown in authenticator apps (default "Latchkey")
}

func (c AuthConfig) withDefaults() AuthConfig {
	if c.Argon2.Memory == 0 {
		c.Argon2 = authn.DefaultArgon2
	}
	if c.SessionTTL == 0 {
		c.SessionTTL = 7 * 24 * time.Hour
	}
	if c.IdleTTL == 0 {
		c.IdleTTL = 24 * time.Hour
	}
	if c.RememberTTL == 0 {
		c.RememberTTL = 30 * 24 * time.Hour
	}
	if c.Issuer == "" {
		c.Issuer = "Latchkey"
	}
	return c
}

// Auth handles credentials, login and sessions.
type Auth struct {
	st  *store.Store
	svc *Service
	box *lkcrypto.Box
	cfg AuthConfig
	now func() time.Time
}

// NewAuth returns the authentication service. box encrypts TOTP secrets.
func NewAuth(st *store.Store, svc *Service, box *lkcrypto.Box, cfg AuthConfig) *Auth {
	return &Auth{st: st, svc: svc, box: box, cfg: cfg.withDefaults(), now: time.Now}
}

// Errors returned by login steps. Callers show one generic message for
// ErrInvalidCredentials so they never reveal which part was wrong.
var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrInvalidCode        = errors.New("invalid code")
)

// ThrottledError means the caller must wait before trying again.
type ThrottledError struct{ RetryAfter time.Duration }

func (e *ThrottledError) Error() string {
	return fmt.Sprintf("too many attempts; try again in %s", e.RetryAfter.Round(time.Second))
}

// Throttle rules: threshold of free failures, then exponential delay up to a cap.
type throttleRule struct {
	free int
	max  time.Duration
}

var (
	pairRule = throttleRule{5, 15 * time.Minute} // same IP + same account: hard
	acctRule = throttleRule{5, time.Minute}      // any IP, same account: soft, so attackers cannot lock owners out for long
	ipRule   = throttleRule{20, 15 * time.Minute}
)

func (r throttleRule) delay(failures int) time.Duration {
	if failures < r.free {
		return 0
	}
	d := time.Duration(math.Pow(2, float64(min(failures-r.free, 20)))) * time.Second
	return min(d, r.max)
}

func throttleKeys(ip, user string) (pair, acct, ipk string) {
	return "pair:" + ip + "|" + user, "acct:" + user, "ip:" + ip
}

func (a *Auth) checkThrottle(ctx context.Context, keys ...string) error {
	ts, err := a.st.Q().GetThrottles(ctx, keys...)
	if err != nil {
		return err
	}
	now := a.now()
	var wait time.Duration
	for _, t := range ts {
		if t.NextAllowedAt.After(now) {
			wait = max(wait, t.NextAllowedAt.Sub(now))
		}
	}
	if wait > 0 {
		return &ThrottledError{RetryAfter: wait}
	}
	return nil
}

func (a *Auth) recordFailure(ctx context.Context, ip, user string) {
	pair, acct, ipk := throttleKeys(ip, user)
	rules := map[string]throttleRule{pair: pairRule, acct: acctRule, ipk: ipRule}
	ts, err := a.st.Q().GetThrottles(ctx, pair, acct, ipk)
	if err != nil {
		return
	}
	for key, rule := range rules {
		f := ts[key].Failures + 1
		_ = a.st.Q().PutThrottle(ctx, store.Throttle{Key: key, Failures: f, NextAllowedAt: a.now().Add(rule.delay(f))})
	}
}

func (a *Auth) clearFailures(ctx context.Context, ip, user string) {
	pair, acct, _ := throttleKeys(ip, user)
	_ = a.st.Q().ClearThrottle(ctx, pair)
	_ = a.st.Q().ClearThrottle(ctx, acct)
}

func (a *Auth) audit(ctx context.Context, actor Actor, action, userID string, data map[string]any) {
	_ = a.st.Tx(ctx, func(q *store.Queries) error {
		return q.AppendAudit(ctx, &store.AuditEvent{RealmID: a.svc.realm, Actor: actor.ID, Action: action, TargetType: "user",
			TargetID: userID, IP: actor.IP, UserAgent: actor.UserAgent, Data: data})
	})
}

// SetPassword sets or replaces a user's password. When resetByAdmin is
// true, all of the user's sessions are revoked.
func (a *Auth) SetPassword(ctx context.Context, actor Actor, userID, password string, resetByAdmin bool) error {
	u, err := a.svc.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if err := authn.CheckPassword(password, u.Username); err != nil {
		return &ValidationError{Fields: []FieldError{{"password", trimErr(err, authn.ErrWeakPassword)}}}
	}
	phc, err := authn.HashPassword(ctx, password, a.cfg.Argon2)
	if err != nil {
		return err
	}
	return a.svc.do(ctx, actor, change{action: "credential.password_set", targetType: "user", targetID: func() string { return userID },
		data: func() map[string]any { return map[string]any{"by_admin": resetByAdmin} }},
		func(q *store.Queries) error {
			if err := q.DeleteCredentialsOfType(ctx, userID, "password"); err != nil {
				return err
			}
			if err := q.CreateCredential(ctx, &store.Credential{RealmID: a.svc.realm, UserID: userID, Type: "password", Secret: []byte(phc), Confirmed: true}); err != nil {
				return err
			}
			if resetByAdmin {
				_, err := q.RevokeUserSessions(ctx, userID, "")
				return err
			}
			return nil
		})
}

func trimErr(err, prefix error) string {
	s := err.Error()
	if p := prefix.Error() + ": "; len(s) > len(p) && s[:len(p)] == p {
		return s[len(p):]
	}
	return s
}

// LoginStep is the outcome of a successful first factor.
type LoginStep struct {
	UserID string
	// SecondFactors lists what the user can use next ("totp", "recovery").
	// Empty means the login is complete with the password alone.
	SecondFactors []string
}

// PasswordLogin verifies a username and password. Unknown users, wrong
// passwords and inactive accounts all return ErrInvalidCredentials after the
// same amount of work, so responses do not reveal which usernames exist.
func (a *Auth) PasswordLogin(ctx context.Context, actor Actor, username, password string) (LoginStep, error) {
	u, uerr := a.svc.FindUser(ctx, username)
	userKey := "name:" + username
	if k, err := identity.UsernameKey(username); err == nil {
		userKey = "name:" + k
	}
	if uerr == nil {
		userKey = u.ID
	}
	pair, acct, ipk := throttleKeys(actor.IP, userKey)
	if err := a.checkThrottle(ctx, pair, acct, ipk); err != nil {
		return LoginStep{}, err
	}
	var creds []store.Credential
	if uerr == nil {
		var err error
		if creds, err = a.st.Q().ListCredentials(ctx, u.ID, "password"); err != nil {
			return LoginStep{}, err
		}
	}
	if uerr != nil || len(creds) == 0 {
		authn.DummyVerify(ctx)
		a.recordFailure(ctx, actor.IP, userKey)
		a.audit(ctx, actor, "auth.login_failed", userIDOrEmpty(u, uerr), map[string]any{"username": username, "reason": "unknown_user_or_no_password"})
		return LoginStep{}, ErrInvalidCredentials
	}
	ok, rehash, err := authn.VerifyPassword(ctx, password, string(creds[0].Secret), a.cfg.Argon2)
	if err != nil {
		return LoginStep{}, err
	}
	if !ok || u.Status != "active" {
		a.recordFailure(ctx, actor.IP, userKey)
		reason := "wrong_password"
		if ok {
			reason = "account_" + u.Status
		}
		a.audit(ctx, actor, "auth.login_failed", u.ID, map[string]any{"reason": reason})
		return LoginStep{}, ErrInvalidCredentials
	}
	a.clearFailures(ctx, actor.IP, userKey)
	if rehash {
		if phc, err := authn.HashPassword(ctx, password, a.cfg.Argon2); err == nil {
			c := creds[0]
			c.Secret = []byte(phc)
			_ = a.st.Q().UpdateCredential(ctx, &c)
		}
	}
	step := LoginStep{UserID: u.ID}
	factors, err := a.secondFactors(ctx, u.ID)
	if err != nil {
		return LoginStep{}, err
	}
	step.SecondFactors = factors
	return step, nil
}

func userIDOrEmpty(u User, err error) string {
	if err != nil {
		return ""
	}
	return u.ID
}

func (a *Auth) secondFactors(ctx context.Context, userID string) ([]string, error) {
	creds, err := a.st.Q().ListCredentials(ctx, userID, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range creds {
		if c.Confirmed && (c.Type == "totp" || c.Type == "recovery") && !slices.Contains(out, c.Type) {
			out = append(out, c.Type)
		}
	}
	if !slices.Contains(out, "totp") {
		return nil, nil // recovery codes alone are not a second factor
	}
	return out, nil
}

// HasMFA reports whether the user has a confirmed second factor.
func (a *Auth) HasMFA(ctx context.Context, userID string) (bool, error) {
	f, err := a.secondFactors(ctx, userID)
	return len(f) > 0, err
}

// VerifySecondFactor checks a TOTP code or a recovery code (used up on
// success). It returns the method used for the session's amr.
func (a *Auth) VerifySecondFactor(ctx context.Context, actor Actor, userID, code string) (string, error) {
	pair, acct, ipk := throttleKeys(actor.IP, userID)
	if err := a.checkThrottle(ctx, pair, acct, ipk); err != nil {
		return "", err
	}
	creds, err := a.st.Q().ListCredentials(ctx, userID, "")
	if err != nil {
		return "", err
	}
	now := a.now()
	for _, c := range creds {
		if c.Type != "totp" || !c.Confirmed {
			continue
		}
		secret, err := a.box.Open(c.Secret, "totp:"+c.ID)
		if err != nil {
			return "", fmt.Errorf("totp secret: %w", err)
		}
		last, _ := c.PublicData["last_step"].(float64)
		if ok, step := authn.VerifyTOTP(string(secret), code, now, int64(last)); ok {
			c.PublicData["last_step"] = step
			c.LastUsedAt = &now
			if err := a.st.Q().UpdateCredential(ctx, &c); err != nil {
				return "", err
			}
			a.clearFailures(ctx, actor.IP, userID)
			return "otp", nil
		}
	}
	h := authn.HashRecoveryCode(code)
	for _, c := range creds {
		if c.Type == "recovery" && bytes.Equal(c.Secret, h) {
			if err := a.st.Q().DeleteCredential(ctx, userID, c.ID); err != nil {
				return "", err
			}
			a.clearFailures(ctx, actor.IP, userID)
			left := 0
			for _, x := range creds {
				if x.Type == "recovery" {
					left++
				}
			}
			a.audit(ctx, actor, "auth.recovery_code_used", userID, map[string]any{"remaining": left - 1})
			return "otp", nil
		}
	}
	a.recordFailure(ctx, actor.IP, userID)
	a.audit(ctx, actor, "auth.mfa_failed", userID, nil)
	return "", ErrInvalidCode
}

// TOTPEnrollment is shown to the user while setting up an authenticator app.
type TOTPEnrollment struct {
	CredentialID string
	Secret       string // for manual entry
	URI          string // otpauth:// for the QR code
}

// BeginTOTP starts enrollment. Nothing changes for login until ConfirmTOTP.
func (a *Auth) BeginTOTP(ctx context.Context, userID, label string) (TOTPEnrollment, error) {
	u, err := a.svc.GetUser(ctx, userID)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	secret := authn.NewTOTPSecret()
	c := store.Credential{ID: store.NewID(), RealmID: a.svc.realm, UserID: userID, Type: "totp", Label: label, Confirmed: false}
	c.Secret = a.box.Seal([]byte(secret), "totp:"+c.ID)
	if err := a.st.Q().CreateCredential(ctx, &c); err != nil {
		return TOTPEnrollment{}, err
	}
	return TOTPEnrollment{CredentialID: c.ID, Secret: secret, URI: authn.TOTPURI(secret, a.cfg.Issuer, u.Username)}, nil
}

// ConfirmTOTP finishes enrollment with a code from the app. The first
// confirmed factor also creates recovery codes, returned once.
func (a *Auth) ConfirmTOTP(ctx context.Context, actor Actor, userID, credID, code string) (recoveryCodes []string, err error) {
	creds, err := a.st.Q().ListCredentials(ctx, userID, "totp")
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(creds, func(c store.Credential) bool { return c.ID == credID && !c.Confirmed })
	if i < 0 {
		return nil, store.ErrNotFound
	}
	c := creds[i]
	secret, err := a.box.Open(c.Secret, "totp:"+c.ID)
	if err != nil {
		return nil, err
	}
	ok, step := authn.VerifyTOTP(string(secret), code, a.now(), 0)
	if !ok {
		return nil, &ValidationError{Fields: []FieldError{{"code", "does not match; check the time on your phone and try the newest code"}}}
	}
	c.Confirmed = true
	c.PublicData["last_step"] = step
	err = a.svc.do(ctx, actor, change{action: "credential.totp_added", targetType: "user", targetID: func() string { return userID }, access: true},
		func(q *store.Queries) error { return q.UpdateCredential(ctx, &c) })
	if err != nil {
		return nil, err
	}
	existing, err := a.st.Q().ListCredentials(ctx, userID, "recovery")
	if err != nil || len(existing) > 0 {
		return nil, err
	}
	return a.NewRecoveryCodes(ctx, actor, userID)
}

// NewRecoveryCodes replaces the user's recovery codes and returns the new
// ones (shown once).
func (a *Auth) NewRecoveryCodes(ctx context.Context, actor Actor, userID string) ([]string, error) {
	codes, hashes := authn.NewRecoveryCodes()
	err := a.svc.do(ctx, actor, change{action: "credential.recovery_codes_created", targetType: "user", targetID: func() string { return userID }},
		func(q *store.Queries) error {
			if err := q.DeleteCredentialsOfType(ctx, userID, "recovery"); err != nil {
				return err
			}
			for _, h := range hashes {
				if err := q.CreateCredential(ctx, &store.Credential{RealmID: a.svc.realm, UserID: userID, Type: "recovery", Secret: h, Confirmed: true}); err != nil {
					return err
				}
			}
			return nil
		})
	return codes, err
}

// RemoveCredential deletes one of the user's credentials (e.g. a lost phone).
func (a *Auth) RemoveCredential(ctx context.Context, actor Actor, userID, credID string) error {
	return a.svc.do(ctx, actor, change{action: "credential.removed", targetType: "user", targetID: func() string { return userID }, access: true,
		data: func() map[string]any { return map[string]any{"credential_id": credID} }},
		func(q *store.Queries) error { return q.DeleteCredential(ctx, userID, credID) })
}

// ACR maps sign-in methods to an assurance level (docs/06).
func ACR(amr []string) string {
	switch {
	case slices.Contains(amr, "hwk") || slices.Contains(amr, "swk"):
		return "gold"
	case slices.Contains(amr, "otp") || slices.Contains(amr, "mfa"):
		return "silver"
	}
	return "bronze"
}

// NewSession is the input for CreateSession.
type NewSession struct {
	UserID   string
	AMR      []string
	Remember bool
}

// CreateSession starts a session and returns its cookie token (shown once).
func (a *Auth) CreateSession(ctx context.Context, actor Actor, in NewSession) (store.Session, string, error) {
	token := lkcrypto.Token("lks_", 32)
	now := a.now()
	abs, idle := a.cfg.SessionTTL, a.cfg.IdleTTL
	if in.Remember {
		abs, idle = a.cfg.RememberTTL, a.cfg.RememberTTL
	}
	amr := in.AMR
	if len(amr) > 1 && !slices.Contains(amr, "mfa") {
		amr = append(slices.Clone(amr), "mfa")
	}
	s := store.Session{RealmID: a.svc.realm, UserID: in.UserID, TokenHash: lkcrypto.HashToken(token), AuthTime: now, AMR: amr, ACR: ACR(amr),
		IP: actor.IP, UserAgent: actor.UserAgent, ExpiresAt: now.Add(abs), IdleExpiresAt: now.Add(idle)}
	err := a.st.Tx(ctx, func(q *store.Queries) error {
		if err := q.CreateSession(ctx, &s); err != nil {
			return err
		}
		u, err := q.GetUser(ctx, a.svc.realm, in.UserID)
		if err != nil {
			return err
		}
		u.LastLoginAt = &now
		if err := q.UpdateUser(ctx, &u); err != nil {
			return err
		}
		return q.AppendAudit(ctx, &store.AuditEvent{RealmID: a.svc.realm, Actor: "user:" + in.UserID, Action: "auth.login",
			TargetType: "session", TargetID: s.ID, IP: actor.IP, UserAgent: actor.UserAgent, Data: map[string]any{"amr": amr, "acr": s.ACR}})
	})
	return s, token, err
}

// ErrNoSession means the token is unknown, expired, revoked, or its user is
// no longer active.
var ErrNoSession = errors.New("no valid session")

// LookupSession validates a cookie token and extends the idle timeout.
func (a *Auth) LookupSession(ctx context.Context, token string) (store.Session, error) {
	s, err := a.st.Q().GetSessionByToken(ctx, lkcrypto.HashToken(token))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.Session{}, ErrNoSession
		}
		return store.Session{}, err
	}
	now := a.now()
	if s.RevokedAt != nil || now.After(s.ExpiresAt) || now.After(s.IdleExpiresAt) {
		return store.Session{}, ErrNoSession
	}
	u, err := a.svc.GetUser(ctx, s.UserID)
	if err != nil || u.Status != "active" {
		return store.Session{}, ErrNoSession
	}
	idle := a.cfg.IdleTTL
	if s.ExpiresAt.Sub(s.CreatedAt) > a.cfg.SessionTTL { // a "remember me" session
		idle = a.cfg.RememberTTL
	}
	until := now.Add(idle)
	if until.After(s.ExpiresAt) {
		until = s.ExpiresAt
	}
	_ = a.st.Q().TouchSession(ctx, s.ID, until)
	return s, nil
}

// StepUp records a fresh, possibly stronger sign-in on an existing session.
func (a *Auth) StepUp(ctx context.Context, s store.Session, amr []string) (store.Session, error) {
	merged := slices.Clone(s.AMR)
	for _, m := range amr {
		if !slices.Contains(merged, m) {
			merged = append(merged, m)
		}
	}
	if len(merged) > 1 && !slices.Contains(merged, "mfa") {
		merged = append(merged, "mfa")
	}
	now := a.now()
	if err := a.st.Q().UpdateSessionAuth(ctx, s.ID, now, merged, ACR(merged)); err != nil {
		return s, err
	}
	s.AuthTime, s.AMR, s.ACR = now, merged, ACR(merged)
	return s, nil
}

// Logout revokes one session.
func (a *Auth) Logout(ctx context.Context, s store.Session) error {
	return a.st.Q().RevokeSession(ctx, s.UserID, s.ID)
}

// SignOutEverywhere revokes all of a user's sessions except keepID.
func (a *Auth) SignOutEverywhere(ctx context.Context, actor Actor, userID, keepID string) (int64, error) {
	var n int64
	err := a.svc.do(ctx, actor, change{action: "auth.signed_out_everywhere", targetType: "user", targetID: func() string { return userID },
		data: func() map[string]any { return map[string]any{"sessions": n} }},
		func(q *store.Queries) error {
			var err error
			n, err = q.RevokeUserSessions(ctx, userID, keepID)
			return err
		})
	return n, err
}

// Sessions lists a user's live sessions.
func (a *Auth) Sessions(ctx context.Context, userID string) ([]store.Session, error) {
	return a.st.Q().ListSessions(ctx, userID)
}
