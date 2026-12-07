// Package web serves Latchkey's always-on pages on the auth host: sign-in,
// two-step verification, MFA enrollment, step-up, sign-out and a small
// account page. Server-rendered, no JavaScript (ADR-0005 amendment).
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Cookie names.
const (
	SessionCookie = "lk_session"
	flowCookie    = "lk_flow"
	csrfCookie    = "lk_csrf"
)

// Config describes where the pages live.
type Config struct {
	ExternalURL  *url.URL // e.g. https://auth.home.example
	CookieDomain string   // parent domain for the session cookie, e.g. home.example ("" = host-only)
}

// Server serves the pages.
type Server struct {
	cfg     Config
	svc     *core.Service
	auth    *core.Auth
	dec     *core.Decider
	box     *lkcrypto.Box  // encrypts the flow and passkey-ceremony cookies
	pk      *core.Passkeys // nil = passkeys off
	proxies *httpx.Proxies
	log     *slog.Logger
	pages   map[string]*template.Template
	mux     *http.ServeMux
	now     func() time.Time
}

// New builds the page server. flowKey is a 32-byte key (crypto.PurposeFlow).
func New(cfg Config, svc *core.Service, auth *core.Auth, dec *core.Decider, flowKey []byte, proxies *httpx.Proxies, log *slog.Logger) (*Server, error) {
	box, err := lkcrypto.NewBox(flowKey)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, svc: svc, auth: auth, dec: dec, box: box, proxies: proxies, log: log, pages: map[string]*template.Template{},
		mux: http.NewServeMux(), now: time.Now}
	for _, p := range []string{"login", "mfa", "enroll", "codes", "account", "password", "message", "recovery", "passkeys"} {
		t, err := template.ParseFS(templateFS, "templates/layout.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		s.pages[p] = t
	}
	static, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	s.mux.HandleFunc("GET /{$}", s.home)
	s.mux.HandleFunc("GET /login", s.loginPage)
	s.mux.HandleFunc("POST /login", s.loginSubmit)
	s.mux.HandleFunc("GET /login/mfa", s.mfaPage)
	s.mux.HandleFunc("POST /login/mfa", s.mfaSubmit)
	s.mux.HandleFunc("GET /login/enroll", s.enrollPage)
	s.mux.HandleFunc("POST /login/enroll", s.enrollSubmit)
	s.mux.HandleFunc("GET /login/continue", s.loginContinue)
	s.mux.HandleFunc("POST /logout", s.logout)
	s.mux.HandleFunc("GET /account", s.account)
	s.mux.HandleFunc("GET /account/mfa", s.accountMFAPage)
	s.mux.HandleFunc("POST /account/mfa", s.accountMFASubmit)
	s.mux.HandleFunc("GET /account/password", s.passwordPage)
	s.mux.HandleFunc("POST /account/password", s.passwordSubmit)
	s.mux.HandleFunc("GET /account/recovery", s.recoveryPage)
	s.mux.HandleFunc("POST /account/recovery", s.recoverySubmit)
	s.mux.HandleFunc("POST /account/signout-everywhere", s.signOutEverywhere)
	s.mux.HandleFunc("GET /account/avatar", s.avatarGet)
	s.mux.HandleFunc("POST /account/avatar", s.avatarSet)
	s.mux.HandleFunc("POST /account/avatar/remove", s.avatarRemove)
	s.mux.HandleFunc("POST /login/passkey/options", s.passkeyLoginOptions)
	s.mux.HandleFunc("POST /login/passkey/verify", s.passkeyLoginVerify)
	s.mux.HandleFunc("GET /account/passkeys", s.passkeysPage)
	s.mux.HandleFunc("POST /account/passkeys/options", s.passkeyRegisterOptions)
	s.mux.HandleFunc("POST /account/passkeys/verify", s.passkeyRegisterVerify)
	s.mux.HandleFunc("POST /account/passkeys/remove", s.passkeyRemove)
	return s, nil
}

// WithPasskeys turns on passkey sign-in and management.
func (s *Server) WithPasskeys(p *core.Passkeys) *Server { s.pk = p; return s }

// Handler returns the pages with security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// No form-action: the redirect after a sign-in form may go to any
		// registered app (OIDC clients can live on other domains), and
		// Chrome applies form-action to that redirect chain.
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer Chrome sends
		// "Origin: null" on our own form posts, which the CSRF check rejects.
		h.Set("Referrer-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		s.mux.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- helpers

type view struct {
	Title, Error, Notice, CSRF, RD, Username string
	StepUp, Forced                           bool
	QR                                       template.URL // server-generated data: URI (trusted)
	Secret, CredID, Action                   string
	Codes                                    []string
	Next, NextLabel, Heading, Body           string
	User                                     core.User
	HasMFA                                   bool
	Sessions                                 int
	AvatarURL, Initials                      string
	Passkeys                                 bool // passkeys enabled on this server
	PasskeyCount                             int
	Creds                                    []core.CredentialInfo
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, status int, v view) {
	if v.CSRF == "" {
		v.CSRF = s.csrf(w, r)
	}
	v.Passkeys = s.pk != nil
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.pages[page].ExecuteTemplate(w, "layout", v); err != nil {
		s.log.Error("web: render", "page", page, "err", err)
	}
}

func (s *Server) secure() bool {
	return s.cfg.ExternalURL == nil || s.cfg.ExternalURL.Scheme == "https"
}

func (s *Server) actor(r *http.Request, who string) core.Actor {
	if who == "" {
		who = "anonymous"
	}
	return core.Actor{ID: who, IP: s.proxies.ClientIP(r).String(), UserAgent: r.UserAgent()}
}

// csrf returns the request's CSRF token, setting the cookie if needed.
func (s *Server) csrf(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) >= 20 {
		return c.Value
	}
	tok := lkcrypto.Token("", 24)
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: tok, Path: "/", HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteStrictMode})
	r.AddCookie(&http.Cookie{Name: csrfCookie, Value: tok})
	return tok
}

// checkCSRF verifies the double-submit token and, when present, that the
// Origin header is the auth host itself.
func (s *Server) checkCSRF(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" && s.cfg.ExternalURL != nil {
		if u, err := url.Parse(o); err != nil || !strings.EqualFold(u.Host, s.cfg.ExternalURL.Host) {
			return false
		}
	}
	c, err := r.Cookie(csrfCookie)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostFormValue("csrf"))) == 1
}

func (s *Server) badCSRF(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "message", http.StatusForbidden, view{Title: "Expired", Heading: "This form expired",
		Body: "Please try again. (The page was open too long, or the request did not come from this site.)", Next: "/login"})
}

// flow is the state between sign-in steps, kept in an encrypted cookie.
type flow struct {
	UserID   string   `json:"u"`
	Step     string   `json:"s"` // mfa | enroll | codes
	RD       string   `json:"r"`
	Remember bool     `json:"m,omitempty"`
	AMR      []string `json:"a"`
	StepUp   bool     `json:"x,omitempty"`
	CredID   string   `json:"c,omitempty"`
	Codes    []string `json:"k,omitempty"`
	Expires  int64    `json:"e"`
}

const flowTTL = 10 * time.Minute

func (s *Server) setFlow(w http.ResponseWriter, f flow) {
	f.Expires = s.now().Add(flowTTL).Unix()
	b, _ := json.Marshal(f)
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: base64.RawURLEncoding.EncodeToString(s.box.Seal(b, "login-flow")),
		Path: "/", HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode, MaxAge: int(flowTTL.Seconds())})
}

func (s *Server) getFlow(r *http.Request, step string) (flow, bool) {
	c, err := r.Cookie(flowCookie)
	if err != nil {
		return flow{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return flow{}, false
	}
	b, err := s.box.Open(raw, "login-flow")
	if err != nil {
		return flow{}, false
	}
	var f flow
	if json.Unmarshal(b, &f) != nil || f.Expires < s.now().Unix() || (step != "" && f.Step != step) {
		return flow{}, false
	}
	return f, true
}

func (s *Server) clearFlow(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure()})
}

func (s *Server) setSession(w http.ResponseWriter, token string, remember bool) {
	c := &http.Cookie{Name: SessionCookie, Value: token, Path: "/", Domain: s.cfg.CookieDomain, HttpOnly: true,
		Secure: s.secure(), SameSite: http.SameSiteLaxMode}
	if remember {
		c.MaxAge = int((30 * 24 * time.Hour).Seconds())
	}
	http.SetCookie(w, c)
}

func (s *Server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", Domain: s.cfg.CookieDomain, MaxAge: -1,
		HttpOnly: true, Secure: s.secure(), SameSite: http.SameSiteLaxMode})
}

// session returns the caller's valid session, if any.
func (s *Server) session(r *http.Request) (store.Session, bool) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return store.Session{}, false
	}
	sess, err := s.auth.LookupSession(r.Context(), c.Value)
	return sess, err == nil
}

// SafeRedirect returns rd if it points at the auth host or a registered
// app host (preventing open redirects), else "".
func (s *Server) SafeRedirect(ctx context.Context, rd string) string {
	if rd == "" {
		return ""
	}
	if strings.HasPrefix(rd, "/") && !strings.HasPrefix(rd, "//") && !strings.HasPrefix(rd, "/\\") {
		return rd
	}
	u, err := url.Parse(rd)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && (u.Scheme != "http" || s.secure())) {
		return ""
	}
	if s.cfg.ExternalURL != nil && strings.EqualFold(u.Host, s.cfg.ExternalURL.Host) {
		return u.String()
	}
	if _, err := s.svc.AppForHost(ctx, u.Host); err == nil {
		return u.String()
	}
	return ""
}

func qrDataURI(text string) (template.URL, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	code.Scale = 6
	// Built entirely from our own PNG bytes, so it is safe to mark trusted.
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())), nil //nolint:gosec // see above
}

// ---------------------------------------------------------------- sign-in

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/account", http.StatusFound)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	rd := s.SafeRedirect(r.Context(), r.URL.Query().Get("rd"))
	stepUp := r.URL.Query().Get("stepup") == "1"
	if sess, ok := s.session(r); ok && !stepUp {
		if rd == "" {
			rd = "/account"
		}
		http.Redirect(w, r, rd, http.StatusFound)
		return
	} else if ok && stepUp {
		u, _ := s.svc.GetUser(r.Context(), sess.UserID)
		s.render(w, r, "login", 200, view{Title: "Confirm it's you", RD: rd, StepUp: true, Username: u.Username})
		return
	}
	s.render(w, r, "login", 200, view{Title: "Sign in", RD: rd})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	ctx := r.Context()
	rd := s.SafeRedirect(ctx, r.PostFormValue("rd"))
	username := strings.TrimSpace(r.PostFormValue("username"))
	stepUp := r.PostFormValue("stepup") == "1"
	v := view{Title: "Sign in", RD: rd, Username: username, StepUp: stepUp}
	step, err := s.auth.PasswordLogin(ctx, s.actor(r, ""), username, r.PostFormValue("password"))
	var th *core.ThrottledError
	switch {
	case errors.As(err, &th):
		v.Error = "Too many attempts. Try again in " + th.RetryAfter.Round(time.Second).String() + "."
		s.render(w, r, "login", http.StatusTooManyRequests, v)
		return
	case errors.Is(err, core.ErrInvalidCredentials):
		v.Error = "That username and password don't match."
		s.render(w, r, "login", http.StatusUnauthorized, v)
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	if stepUp {
		sess, ok := s.session(r)
		if !ok || sess.UserID != step.UserID {
			v.Error = "Sign in as the account that is already signed in, or sign out first."
			s.render(w, r, "login", http.StatusUnauthorized, v)
			return
		}
	}
	f := flow{UserID: step.UserID, RD: rd, Remember: r.PostFormValue("remember") == "1", AMR: []string{"pwd"}, StepUp: stepUp}
	if len(step.SecondFactors) > 0 {
		f.Step = "mfa"
		s.setFlow(w, f)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	s.afterFactors(w, r, f)
}

// afterFactors runs once all of the user's factors are verified: admins
// without MFA must enroll first (ADR-0016); then the session is created.
func (s *Server) afterFactors(w http.ResponseWriter, r *http.Request, f flow) {
	ctx := r.Context()
	if len(f.AMR) < 2 {
		admin, err := s.dec.IsAdmin(ctx, f.UserID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if admin && s.pk != nil {
			if n, _ := s.auth.PasskeyCount(ctx, f.UserID); n > 0 {
				s.render(w, r, "login", http.StatusUnauthorized, view{Title: "Sign in", RD: f.RD,
					Error: "Administrators need two-step verification: use \"Sign in with a passkey\" below."})
				return
			}
		}
		if admin {
			f.Step = "enroll"
			s.setFlow(w, f)
			http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
			return
		}
	}
	s.finish(w, r, f)
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, f flow) {
	loc, err := s.complete(w, r, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, loc, http.StatusSeeOther)
}

// complete creates (or steps up) the session and returns where to go next.
func (s *Server) complete(w http.ResponseWriter, r *http.Request, f flow) (string, error) {
	ctx := r.Context()
	actor := s.actor(r, "user:"+f.UserID)
	s.clearFlow(w)
	if f.StepUp {
		sess, ok := s.session(r)
		if !ok || sess.UserID != f.UserID {
			return "/login", nil
		}
		if _, err := s.auth.StepUp(ctx, sess, f.AMR); err != nil {
			return "", err
		}
	} else {
		_, token, err := s.auth.CreateSession(ctx, actor, core.NewSession{UserID: f.UserID, AMR: f.AMR, Remember: f.Remember})
		if err != nil {
			return "", err
		}
		s.setSession(w, token, f.Remember)
	}
	if f.RD == "" {
		return "/account", nil
	}
	return f.RD, nil
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.getFlow(r, "mfa"); !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	s.render(w, r, "mfa", 200, view{Title: "Two-step verification"})
}

func (s *Server) mfaSubmit(w http.ResponseWriter, r *http.Request) {
	f, ok := s.getFlow(r, "mfa")
	if !ok || !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	method, err := s.auth.VerifySecondFactor(r.Context(), s.actor(r, "user:"+f.UserID), f.UserID, r.PostFormValue("code"))
	var th *core.ThrottledError
	switch {
	case errors.As(err, &th):
		s.render(w, r, "mfa", http.StatusTooManyRequests, view{Title: "Two-step verification", Error: "Too many attempts. Try again in " + th.RetryAfter.Round(time.Second).String() + "."})
		return
	case errors.Is(err, core.ErrInvalidCode):
		s.render(w, r, "mfa", http.StatusUnauthorized, view{Title: "Two-step verification", Error: "That code didn't work. Codes change every 30 seconds."})
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	f.AMR = append(f.AMR, method)
	s.finish(w, r, f)
}

func (s *Server) enrollView(r *http.Request, userID, action string, forced bool) (view, string, error) {
	enr, err := s.auth.BeginTOTP(r.Context(), userID, "authenticator app")
	if err != nil {
		return view{}, "", err
	}
	img, err := qrDataURI(enr.URI)
	if err != nil {
		return view{}, "", err
	}
	return view{Title: "Set up two-step verification", QR: img, Secret: enr.Secret, CredID: enr.CredentialID, Action: action, Forced: forced}, enr.CredentialID, nil
}

func (s *Server) enrollPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.getFlow(r, "enroll")
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	v, credID, err := s.enrollView(r, f.UserID, "/login/enroll", true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f.CredID = credID
	s.setFlow(w, f)
	s.render(w, r, "enroll", 200, v)
}

func (s *Server) enrollSubmit(w http.ResponseWriter, r *http.Request) {
	f, ok := s.getFlow(r, "enroll")
	if !ok || !s.checkCSRF(r) || r.PostFormValue("cred") != f.CredID {
		s.badCSRF(w, r)
		return
	}
	codes, err := s.auth.ConfirmTOTP(r.Context(), s.actor(r, "user:"+f.UserID), f.UserID, f.CredID, r.PostFormValue("code"))
	if core.IsValidation(err) {
		v, credID, verr := s.enrollView(r, f.UserID, "/login/enroll", true)
		if verr != nil {
			s.fail(w, r, verr)
			return
		}
		f.CredID = credID
		s.setFlow(w, f)
		v.Error = "That code didn't match. Scan the new code below and try again."
		s.render(w, r, "enroll", http.StatusUnprocessableEntity, v)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f.AMR = append(f.AMR, "otp")
	f.Step = "codes"
	f.CredID = ""
	f.Codes = nil // never stored in the cookie; shown on this response only
	s.setFlow(w, f)
	s.render(w, r, "codes", 200, view{Title: "Recovery codes", Codes: codes, Next: "/login/continue"})
}

func (s *Server) loginContinue(w http.ResponseWriter, r *http.Request) {
	f, ok := s.getFlow(r, "codes")
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	s.finish(w, r, f)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	if sess, ok := s.session(r); ok {
		_ = s.auth.Logout(r.Context(), sess)
	}
	s.clearSession(w)
	s.render(w, r, "message", 200, view{Title: "Signed out", Heading: "You're signed out", Body: "You can close this tab.", Next: "/login", NextLabel: "Sign in again"})
}

// ---------------------------------------------------------------- account

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (store.Session, core.User, bool) {
	sess, ok := s.session(r)
	if !ok {
		http.Redirect(w, r, "/login?rd="+url.QueryEscape(r.URL.Path), http.StatusFound)
		return sess, core.User{}, false
	}
	u, err := s.svc.GetUser(r.Context(), sess.UserID)
	if err != nil {
		s.fail(w, r, err)
		return sess, u, false
	}
	return sess, u, true
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.renderAccount(w, r, u, "")
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, u core.User, notice string) {
	hasMFA, err := s.auth.HasMFA(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sessions, _ := s.auth.Sessions(r.Context(), u.ID)
	pkCount, _ := s.auth.PasskeyCount(r.Context(), u.ID)
	v := view{Title: "Your account", User: u, HasMFA: hasMFA || pkCount > 0, Sessions: len(sessions), PasskeyCount: pkCount,
		Notice: notice, Initials: initials(u)}
	if u.AvatarAt != nil {
		v.AvatarURL = fmt.Sprintf("/account/avatar?v=%d", u.AvatarAt.Unix())
	}
	if strings.HasPrefix(notice, "!") {
		v.Notice, v.Error = "", notice[1:]
	}
	s.render(w, r, "account", 200, v)
}

func (s *Server) accountMFAPage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	v, _, err := s.enrollView(r, u.ID, "/account/mfa", false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, "enroll", 200, v)
}

func (s *Server) accountMFASubmit(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	codes, err := s.auth.ConfirmTOTP(r.Context(), s.actor(r, "user:"+u.ID), u.ID, r.PostFormValue("cred"), r.PostFormValue("code"))
	if core.IsValidation(err) {
		v, _, verr := s.enrollView(r, u.ID, "/account/mfa", false)
		if verr != nil {
			s.fail(w, r, verr)
			return
		}
		v.Error = "That code didn't match. Scan the new code below and try again."
		s.render(w, r, "enroll", http.StatusUnprocessableEntity, v)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_, _ = s.auth.StepUp(r.Context(), sess, []string{"otp"})
	if len(codes) == 0 {
		s.renderAccount(w, r, u, "Two-step verification is on.")
		return
	}
	s.render(w, r, "codes", 200, view{Title: "Recovery codes", Codes: codes, Next: "/account"})
}

func (s *Server) recoveryPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSession(w, r); !ok {
		return
	}
	s.render(w, r, "recovery", 200, view{Title: "Recovery codes"})
}

func (s *Server) recoverySubmit(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	codes, err := s.auth.NewRecoveryCodes(r.Context(), s.actor(r, "user:"+u.ID), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, "codes", 200, view{Title: "Recovery codes", Codes: codes, Next: "/account"})
}

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	s.render(w, r, "password", 200, view{Title: "Change password", User: u})
}

func (s *Server) passwordSubmit(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	actor := s.actor(r, "user:"+u.ID)
	if _, err := s.auth.PasswordLogin(r.Context(), actor, u.Username, r.PostFormValue("current")); err != nil {
		s.render(w, r, "password", http.StatusUnauthorized, view{Title: "Change password", User: u, Error: "Your current password is not correct."})
		return
	}
	err := s.auth.SetPassword(r.Context(), actor, u.ID, r.PostFormValue("new"), false)
	var v *core.ValidationError
	if errors.As(err, &v) {
		s.render(w, r, "password", http.StatusUnprocessableEntity, view{Title: "Change password", User: u, Error: "New password: " + v.Fields[0].Message})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_, _ = s.auth.SignOutEverywhere(r.Context(), actor, u.ID, sess.ID)
	s.renderAccount(w, r, u, "Password changed. Your other sessions were signed out.")
}

func (s *Server) signOutEverywhere(w http.ResponseWriter, r *http.Request) {
	sess, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	n, err := s.auth.SignOutEverywhere(r.Context(), s.actor(r, "user:"+u.ID), u.ID, sess.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.renderAccount(w, r, u, "Signed out of "+itoa(n)+" other session(s).")
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("web: request failed", "path", r.URL.Path, "err", err)
	s.render(w, r, "message", http.StatusInternalServerError, view{Title: "Error", Heading: "Something went wrong",
		Body: "Please try again in a moment.", Next: "/login"})
}

// initials for the account page's placeholder picture.
func initials(u core.User) string {
	name := u.DisplayName
	if name == "" {
		name = u.Username
	}
	out := ""
	for _, w := range strings.Fields(name) {
		for _, r := range w {
			out += strings.ToUpper(string(r))
			break
		}
		if len([]rune(out)) == 2 {
			break
		}
	}
	return out
}

func (s *Server) avatarGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.session(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	img, at, err := s.svc.Avatar(r.Context(), sess.UserID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, at.UnixNano()))
	_, _ = w.Write(img)
}

func (s *Server) avatarSet(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, core.MaxAvatarUpload+64<<10)
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(core.MaxAvatarUpload); err != nil {
		s.renderAccount(w, r, u, "!That file is too large. Use an image of at most 5 MB.")
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	f, _, err := r.FormFile("photo")
	if err != nil {
		s.renderAccount(w, r, u, "!Choose an image first.")
		return
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, core.MaxAvatarUpload+1))
	if err != nil || len(data) > core.MaxAvatarUpload {
		s.renderAccount(w, r, u, "!That file is too large. Use an image of at most 5 MB.")
		return
	}
	err = s.svc.SetAvatar(r.Context(), s.actor(r, "user:"+u.ID), u.ID, data)
	var v *core.ValidationError
	if errors.As(err, &v) {
		s.renderAccount(w, r, u, "!"+v.Fields[0].Message)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	u, _ = s.svc.GetUser(r.Context(), u.ID)
	s.renderAccount(w, r, u, "Photo updated.")
}

func (s *Server) avatarRemove(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	if !s.checkCSRF(r) {
		s.badCSRF(w, r)
		return
	}
	if err := s.svc.RemoveAvatar(r.Context(), s.actor(r, "user:"+u.ID), u.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	u, _ = s.svc.GetUser(r.Context(), u.ID)
	s.renderAccount(w, r, u, "Photo removed.")
}
