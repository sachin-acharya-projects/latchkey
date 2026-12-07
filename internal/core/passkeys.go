package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Passkeys handles WebAuthn registration and sign-in. Passkeys are
// discoverable credentials, so sign-in needs no username, and with user
// verification they count as multi-factor (docs/06-authentication.md).
type Passkeys struct {
	wa   *webauthn.WebAuthn
	st   *store.Store
	svc  *Service
	auth *Auth
}

// NewPasskeys configures WebAuthn for the auth host. The relying-party ID
// is the external URL's host name, so passkeys belong to the sign-in host.
func NewPasskeys(st *store.Store, svc *Service, auth *Auth, externalURL *url.URL, displayName string) (*Passkeys, error) {
	origin := externalURL.Scheme + "://" + externalURL.Host
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          externalURL.Hostname(),
		RPDisplayName: displayName,
		RPOrigins:     []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	return &Passkeys{wa: wa, st: st, svc: svc, auth: auth}, nil
}

// waUser adapts a user and their passkeys to the library.
type waUser struct {
	u     User
	creds []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return []byte(w.u.ID) }
func (w *waUser) WebAuthnName() string                       { return w.u.Username }
func (w *waUser) WebAuthnDisplayName() string                { return w.u.DisplayName }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

type storedPasskey struct {
	row  store.Credential
	cred webauthn.Credential
}

func (p *Passkeys) load(ctx context.Context, userID string) (*waUser, []storedPasskey, error) {
	u, err := p.svc.GetUser(ctx, userID)
	if err != nil {
		return nil, nil, err
	}
	rows, err := p.st.Q().ListCredentials(ctx, userID, "webauthn")
	if err != nil {
		return nil, nil, err
	}
	w := &waUser{u: u}
	var stored []storedPasskey
	for _, r := range rows {
		raw, _ := json.Marshal(r.PublicData["credential"])
		var c webauthn.Credential
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, nil, fmt.Errorf("stored passkey %s: %w", r.ID, err)
		}
		w.creds = append(w.creds, c)
		stored = append(stored, storedPasskey{r, c})
	}
	return w, stored, nil
}

// BeginRegistration returns the browser options and the ceremony state,
// which the caller keeps (encrypted) until FinishRegistration.
func (p *Passkeys) BeginRegistration(ctx context.Context, userID string) (any, webauthn.SessionData, error) {
	w, _, err := p.load(ctx, userID)
	if err != nil {
		return nil, webauthn.SessionData{}, err
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range w.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, sess, err := p.wa.BeginRegistration(w, webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, webauthn.SessionData{}, err
	}
	return opts, *sess, nil
}

// FinishRegistration verifies the browser's response and stores the passkey.
func (p *Passkeys) FinishRegistration(ctx context.Context, actor Actor, userID, label string, sess webauthn.SessionData, r *http.Request) error {
	w, _, err := p.load(ctx, userID)
	if err != nil {
		return err
	}
	cred, err := p.wa.FinishRegistration(w, sess, r)
	if err != nil {
		return &ValidationError{Fields: []FieldError{{"passkey", "the passkey could not be verified: " + protocolMessage(err)}}}
	}
	if label == "" {
		label = "Passkey added " + time.Now().Format("2 Jan 2006")
	}
	pd, err := credentialData(cred)
	if err != nil {
		return err
	}
	return p.svc.do(ctx, actor, change{action: "credential.passkey_added", targetType: "user", targetID: func() string { return userID }, access: true,
		data: func() map[string]any { return map[string]any{"label": label} }},
		func(q *store.Queries) error {
			return q.CreateCredential(ctx, &store.Credential{RealmID: p.svc.realm, UserID: userID, Type: "webauthn", Label: label, PublicData: pd, Confirmed: true})
		})
}

func credentialData(c *webauthn.Credential) (map[string]any, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return map[string]any{"credential": m, "credential_id": base64.RawURLEncoding.EncodeToString(c.ID)}, nil
}

func protocolMessage(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.Details != "" {
		return pe.Details
	}
	return err.Error()
}

// BeginLogin starts a usernameless sign-in.
func (p *Passkeys) BeginLogin() (any, webauthn.SessionData, error) {
	opts, sess, err := p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, webauthn.SessionData{}, err
	}
	return opts, *sess, nil
}

// ErrPasskeyFailed covers every reason a passkey sign-in is refused.
var ErrPasskeyFailed = errors.New("passkey sign-in failed")

// FinishLogin verifies a sign-in and returns the user and the sign-in
// methods for the session's amr ("hwk"/"swk", plus "mfa" with user
// verification).
func (p *Passkeys) FinishLogin(ctx context.Context, actor Actor, sess webauthn.SessionData, r *http.Request) (string, []string, error) {
	if err := p.auth.checkThrottle(ctx, "ip:"+actor.IP); err != nil {
		return "", nil, err
	}
	var stored []storedPasskey
	var who *waUser
	handler := func(_, userHandle []byte) (webauthn.User, error) {
		w, s, err := p.load(ctx, string(userHandle))
		if err != nil || w.u.Status != "active" {
			return nil, ErrPasskeyFailed
		}
		who, stored = w, s
		return w, nil
	}
	_, cred, err := p.wa.FinishPasskeyLogin(handler, sess, r)
	if err != nil || who == nil {
		p.auth.recordFailure(ctx, actor.IP, "passkey")
		uid := ""
		if who != nil {
			uid = who.u.ID
		}
		p.auth.audit(ctx, actor, "auth.passkey_failed", uid, map[string]any{"reason": fmt.Sprint(err)})
		return "", nil, ErrPasskeyFailed
	}
	if cred.Authenticator.CloneWarning {
		p.auth.audit(ctx, actor, "security.passkey_clone_suspected", who.u.ID, map[string]any{"credential": base64.RawURLEncoding.EncodeToString(cred.ID)})
		return "", nil, ErrPasskeyFailed
	}
	// Persist the new signature counter and last use.
	for _, s := range stored {
		if string(s.cred.ID) != string(cred.ID) {
			continue
		}
		pd, err := credentialData(cred)
		if err != nil {
			return "", nil, err
		}
		now := time.Now()
		s.row.PublicData, s.row.LastUsedAt = pd, &now
		if err := p.st.Q().UpdateCredential(ctx, &s.row); err != nil {
			return "", nil, err
		}
	}
	amr := []string{"swk"}
	if !cred.Flags.BackupEligible {
		amr = []string{"hwk"} // device-bound key, e.g. a hardware security key
	}
	if cred.Flags.UserVerified {
		amr = append(amr, "mfa") // possession + biometric/PIN
	}
	return who.u.ID, amr, nil
}

// CredentialInfo describes one of a user's credentials without secrets.
type CredentialInfo struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Label      string     `json:"label"`
	Confirmed  bool       `json:"confirmed"`
	LastUsedAt *time.Time `json:"last_used_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Credentials lists a user's sign-in methods (recovery codes are summed up
// as one entry, never listed individually).
func (a *Auth) Credentials(ctx context.Context, userID string) ([]CredentialInfo, error) {
	rows, err := a.st.Q().ListCredentials(ctx, userID, "")
	if err != nil {
		return nil, err
	}
	out := []CredentialInfo{}
	recovery := 0
	for _, r := range rows {
		if r.Type == "recovery" {
			recovery++
			continue
		}
		out = append(out, CredentialInfo{ID: r.ID, Type: r.Type, Label: r.Label, Confirmed: r.Confirmed, LastUsedAt: r.LastUsedAt, CreatedAt: r.CreatedAt})
	}
	if recovery > 0 {
		out = append(out, CredentialInfo{ID: "recovery", Type: "recovery", Label: fmt.Sprintf("%d recovery codes left", recovery), Confirmed: true})
	}
	return out, nil
}

// RemoveRecoveryCodes deletes all of a user's recovery codes.
func (a *Auth) RemoveRecoveryCodes(ctx context.Context, actor Actor, userID string) error {
	return a.svc.do(ctx, actor, change{action: "credential.recovery_codes_removed", targetType: "user", targetID: func() string { return userID }},
		func(q *store.Queries) error { return q.DeleteCredentialsOfType(ctx, userID, "recovery") })
}

// PasskeyCount returns how many passkeys a user has.
func (a *Auth) PasskeyCount(ctx context.Context, userID string) (int, error) {
	rows, err := a.st.Q().ListCredentials(ctx, userID, "webauthn")
	return len(rows), err
}
