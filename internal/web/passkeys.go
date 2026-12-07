package web

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
)

const ceremonyCookie = "lk_webauthn"

// ceremony is the WebAuthn state between options and verify, kept in an
// encrypted cookie together with where to go afterwards.
type ceremony struct {
	Kind    string               `json:"k"` // login | register
	Session webauthn.SessionData `json:"s"`
	RD      string               `json:"r,omitempty"`
	StepUp  bool                 `json:"x,omitempty"`
	UserID  string               `json:"u,omitempty"` // register: whose passkey
	Expires int64                `json:"e"`
}

func (s *Server) setCeremony(w http.ResponseWriter, c ceremony) {
	c.Expires = s.now().Add(5 * time.Minute).Unix()
	b, _ := json.Marshal(c)
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: base64.RawURLEncoding.EncodeToString(s.box.Seal(b, "webauthn")),
		Path: "/", HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteStrictMode, MaxAge: 300})
}

func (s *Server) takeCeremony(w http.ResponseWriter, r *http.Request, kind string) (ceremony, bool) {
	http.SetCookie(w, &http.Cookie{Name: ceremonyCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure()})
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return ceremony{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(ck.Value)
	if err != nil {
		return ceremony{}, false
	}
	b, err := s.box.Open(raw, "webauthn")
	if err != nil {
		return ceremony{}, false
	}
	var c ceremony
	if json.Unmarshal(b, &c) != nil || c.Kind != kind || c.Expires < s.now().Unix() {
		return ceremony{}, false
	}
	return c, true
}

func jsonReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, status int, msg string) {
	jsonReply(w, status, map[string]string{"error": msg})
}

// checkJSONCSRF verifies the X-CSRF-Token header against the cookie and the
// Origin header against the auth host (fetch always sends Origin on POST).
func (s *Server) checkJSONCSRF(r *http.Request) bool {
	if s.cfg.ExternalURL != nil {
		u, err := url.Parse(r.Header.Get("Origin"))
		if err != nil || u.Host != s.cfg.ExternalURL.Host {
			return false
		}
	}
	c, err := r.Cookie(csrfCookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.Header.Get("X-CSRF-Token"))) == 1
}

func (s *Server) passkeyGuard(w http.ResponseWriter, r *http.Request) bool {
	if s.pk == nil {
		jsonErr(w, http.StatusNotFound, "Passkeys are not enabled on this server.")
		return false
	}
	if !s.checkJSONCSRF(r) {
		jsonErr(w, http.StatusForbidden, "This page expired. Reload and try again.")
		return false
	}
	return true
}

func (s *Server) passkeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyGuard(w, r) {
		return
	}
	var in struct {
		RD     string `json:"rd"`
		StepUp bool   `json:"stepup"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in)
	opts, sess, err := s.pk.BeginLogin()
	if err != nil {
		s.log.Error("web: passkey options", "err", err)
		jsonErr(w, http.StatusInternalServerError, "Could not start passkey sign-in.")
		return
	}
	s.setCeremony(w, ceremony{Kind: "login", Session: sess, RD: s.SafeRedirect(r.Context(), in.RD), StepUp: in.StepUp})
	jsonReply(w, 200, opts)
}

func (s *Server) passkeyLoginVerify(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyGuard(w, r) {
		return
	}
	c, ok := s.takeCeremony(w, r, "login")
	if !ok {
		jsonErr(w, http.StatusBadRequest, "The sign-in took too long. Try again.")
		return
	}
	userID, amr, err := s.pk.FinishLogin(r.Context(), s.actor(r, ""), c.Session, limitBody(r))
	var th *core.ThrottledError
	switch {
	case errors.As(err, &th):
		jsonErr(w, http.StatusTooManyRequests, "Too many attempts. Try again in "+th.RetryAfter.Round(time.Second).String()+".")
		return
	case err != nil:
		jsonErr(w, http.StatusUnauthorized, "That passkey was not accepted.")
		return
	}
	loc, err := s.complete(w, r, flow{UserID: userID, RD: c.RD, AMR: amr, StepUp: c.StepUp})
	if err != nil {
		s.log.Error("web: passkey session", "err", err)
		jsonErr(w, http.StatusInternalServerError, "Signed in, but the session could not be created.")
		return
	}
	jsonReply(w, 200, map[string]string{"redirect": loc})
}

// limitBody caps the request body (the library reads it directly).
func limitBody(r *http.Request) *http.Request {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(b))
	return r2
}

func (s *Server) passkeysPage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.renderPasskeys(w, r, u, "", "")
}

func (s *Server) renderPasskeys(w http.ResponseWriter, r *http.Request, u core.User, notice, errMsg string) {
	creds, err := s.auth.Credentials(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	creds = slices.DeleteFunc(creds, func(c core.CredentialInfo) bool { return c.Type != "webauthn" })
	s.render(w, r, "passkeys", 200, view{Title: "Passkeys", User: u, Creds: creds, Notice: notice, Error: errMsg})
}

func (s *Server) passkeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyGuard(w, r) {
		return
	}
	sess, ok := s.session(r)
	if !ok {
		jsonErr(w, http.StatusUnauthorized, "Sign in first.")
		return
	}
	opts, data, err := s.pk.BeginRegistration(r.Context(), sess.UserID)
	if err != nil {
		s.log.Error("web: passkey registration options", "err", err)
		jsonErr(w, http.StatusInternalServerError, "Could not start adding a passkey.")
		return
	}
	s.setCeremony(w, ceremony{Kind: "register", Session: data, UserID: sess.UserID})
	jsonReply(w, 200, opts)
}

func (s *Server) passkeyRegisterVerify(w http.ResponseWriter, r *http.Request) {
	if !s.passkeyGuard(w, r) {
		return
	}
	sess, ok := s.session(r)
	c, cok := s.takeCeremony(w, r, "register")
	if !ok || !cok || c.UserID != sess.UserID {
		jsonErr(w, http.StatusBadRequest, "Adding the passkey took too long. Try again.")
		return
	}
	err := s.pk.FinishRegistration(r.Context(), s.actor(r, "user:"+sess.UserID), sess.UserID, r.URL.Query().Get("label"), c.Session, limitBody(r))
	var v *core.ValidationError
	if errors.As(err, &v) {
		jsonErr(w, http.StatusUnprocessableEntity, v.Fields[0].Message)
		return
	}
	if err != nil {
		s.log.Error("web: passkey registration", "err", err)
		jsonErr(w, http.StatusInternalServerError, "The passkey could not be saved.")
		return
	}
	jsonReply(w, 200, map[string]string{"redirect": "/account/passkeys"})
}

func (s *Server) passkeyRemove(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	creds, err := s.auth.Credentials(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := r.PostFormValue("id")
	if !slices.ContainsFunc(creds, func(c core.CredentialInfo) bool { return c.ID == id && c.Type == "webauthn" }) {
		s.renderPasskeys(w, r, u, "", "That passkey no longer exists.")
		return
	}
	if err := s.auth.RemoveCredential(r.Context(), s.actor(r, "user:"+u.ID), u.ID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderPasskeys(w, r, u, "Passkey removed. Also delete it from your device or password manager.", "")
}
