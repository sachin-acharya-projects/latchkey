// Package api is Latchkey's REST API (/api/v1). Every request is
// authenticated (API key now; sessions and OAuth tokens in P1) and every
// operation is authorized by the policy engine as an action on the built-in
// "latchkey" app, e.g. latchkey:users.write on lk:latchkey/users/<id>.
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Server serves the REST API.
type Server struct {
	svc     *core.Service
	dec     *core.Decider
	auth    *core.Auth // optional; enables password endpoints
	issuer  string     // OIDC issuer, shown with client settings
	log     *slog.Logger
	proxies *httpx.Proxies
	mux     *http.ServeMux
	routes  []string // "METHOD /path", for the OpenAPI coverage test
}

// New builds the API. trustedProxies are CIDRs whose X-Forwarded-For is
// believed (Caddy on the Docker network).
func New(svc *core.Service, dec *core.Decider, log *slog.Logger, trustedProxies []string) (*Server, error) {
	proxies, err := httpx.NewProxies(trustedProxies)
	if err != nil {
		return nil, err
	}
	s := &Server{svc: svc, dec: dec, log: log, mux: http.NewServeMux(), proxies: proxies}
	s.register()
	return s, nil
}

// WithAuth enables endpoints that need the authentication service.
func (s *Server) WithAuth(a *core.Auth) *Server { s.auth = a; return s }

// WithIssuer sets the OIDC issuer shown with app client settings.
func (s *Server) WithIssuer(iss string) *Server { s.issuer = iss; return s }

// Handler returns the API with its middleware.
func (s *Server) Handler() http.Handler { return s.recoverer(s.requestMeta(s.mux)) }

// Routes lists registered routes as "METHOD /path".
func (s *Server) Routes() []string { return s.routes }

type ctxKey int

const (
	keyMeta ctxKey = iota
)

// reqMeta is per-request information gathered by middleware.
type reqMeta struct {
	id        string
	ip        netip.Addr
	principal string // set after authentication
	scopes    []string
	session   *store.Session // set when authenticated by the browser session cookie
	csrf      string
}

func meta(r *http.Request) *reqMeta { return r.Context().Value(keyMeta).(*reqMeta) }

func (s *Server) requestMeta(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		m := &reqMeta{id: hex.EncodeToString(b), ip: s.clientIP(r)}
		w.Header().Set("X-Request-Id", m.id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyMeta, m)))
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("api: panic", "path", r.URL.Path, "panic", p)
				problem(w, http.StatusInternalServerError, "Internal error", "Something went wrong on our side.", nil)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) netip.Addr { return s.proxies.ClientIP(r) }

// handle registers an authenticated route.
func (s *Server) handle(pattern string, h func(w http.ResponseWriter, r *http.Request)) {
	s.routes = append(s.routes, pattern)
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if !s.authenticate(w, r) {
			return
		}
		h(w, r)
	})
}

// Cookie names shared with the sign-in pages.
const (
	sessionCookie = "lk_session"
	csrfCookie    = "lk_csrf"
)

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) bool {
	m := meta(r)
	if r.Header.Get("Authorization") == "" && s.auth != nil {
		if c, err := r.Cookie(sessionCookie); err == nil {
			return s.authenticateSession(w, r, m, c.Value)
		}
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="latchkey"`)
		problem(w, http.StatusUnauthorized, "Authentication required", "Send an API key as: Authorization: Bearer lkk_…", nil)
		return false
	}
	k, err := s.svc.AuthenticateAPIKey(r.Context(), strings.TrimSpace(tok))
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="latchkey", error="invalid_token"`)
		problem(w, http.StatusUnauthorized, "Invalid API key", "The key is unknown, revoked or expired, or its owner is disabled.", nil)
		return false
	}
	m.principal, m.scopes = k.Owner, k.Scopes
	return true
}

// authenticateSession accepts the browser session (the console). Changes
// need the CSRF token (from GET /me) in X-CSRF-Token and a same-origin
// request, so other sites cannot act with the user's cookie.
func (s *Server) authenticateSession(w http.ResponseWriter, r *http.Request, m *reqMeta, token string) bool {
	sess, err := s.auth.LookupSession(r.Context(), token)
	if err != nil {
		problem(w, http.StatusUnauthorized, "Signed out", "Your session ended. Sign in again.", nil)
		return false
	}
	csrf := ""
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) >= 20 {
		csrf = c.Value
	} else {
		csrf = lkcrypto.Token("", 24)
		http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: csrf, Path: "/", HttpOnly: true,
			Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https", SameSite: http.SameSiteStrictMode})
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		origin, err := url.Parse(r.Header.Get("Origin"))
		host := r.Host
		if fh := r.Header.Get("X-Forwarded-Host"); fh != "" && s.proxies.FromProxy(r) {
			host = fh
		}
		if err != nil || origin.Host == "" || !strings.EqualFold(origin.Host, host) ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(csrf)) != 1 {
			problem(w, http.StatusForbidden, "Request blocked", "Missing or wrong CSRF token, or the request came from another site. Reload the console.", nil)
			return false
		}
	}
	m.principal, m.session, m.csrf = "user:"+sess.UserID, &sess, csrf
	return true
}

func (s *Server) actor(r *http.Request) core.Actor {
	m := meta(r)
	return core.Actor{ID: m.principal, IP: m.ip.String(), UserAgent: r.UserAgent()}
}

// allow authorizes action on resource for the caller and writes a 403
// (with the reason) when denied.
func (s *Server) allow(w http.ResponseWriter, r *http.Request, action, resource string) bool {
	m := meta(r)
	if len(m.scopes) > 0 {
		inScope := false
		for _, sc := range m.scopes {
			if authz.Match(sc, action) {
				inScope = true
				break
			}
		}
		if !inScope {
			problem(w, http.StatusForbidden, "Outside the key's scopes", fmt.Sprintf("This API key is limited to %v; %s is not included.", m.scopes, action), nil)
			return false
		}
	}
	c := authz.Context{IP: m.ip, Protocol: "api"}
	if m.session != nil { // console: rules about how the admin signed in apply
		c.Authenticated, c.AMR, c.ACR, c.AuthTime = true, m.session.AMR, m.session.ACR, m.session.AuthTime
	}
	d, err := s.dec.Decide(r.Context(), m.principal, action, resource, c)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if !d.Allowed && d.StepUp() {
		problem(w, http.StatusForbidden, "Confirm it's you", "This action needs a stronger or fresher sign-in. Sign in again (with your passkey or code) and retry.", nil)
		return false
	}
	if !d.Allowed {
		problem(w, http.StatusForbidden, "Not allowed", fmt.Sprintf("%s may not %s on %s (%s).", m.principal, action, resource, d.Reason), nil)
		return false
	}
	return true
}

// FieldError mirrors core.FieldError in responses.
type FieldError = core.FieldError

// Problem is an RFC 9457 problem document.
type Problem struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail,omitempty"`
	Errors []FieldError `json:"errors,omitempty"`
}

func problem(w http.ResponseWriter, status int, title, detail string, fields []FieldError) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{Type: "about:blank", Title: title, Status: status, Detail: detail, Errors: fields})
}

// fail maps domain errors to HTTP responses.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var v *core.ValidationError
	switch {
	case errors.As(err, &v):
		problem(w, http.StatusUnprocessableEntity, "Invalid input", "Fix the listed fields and try again.", v.Fields)
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "Not found", "", nil)
	case errors.Is(err, store.ErrStale):
		problem(w, http.StatusPreconditionFailed, "Changed by someone else", "Reload the object and apply your change to the new version.", nil)
	case errors.Is(err, store.ErrConflict):
		problem(w, http.StatusConflict, "Already exists", "", nil)
	case errors.Is(err, errBadRequest):
		problem(w, http.StatusBadRequest, "Bad request", strings.TrimPrefix(err.Error(), errBadRequest.Error()+": "), nil)
	default:
		s.log.Error("api: request failed", "path", r.URL.Path, "request_id", meta(r).id, "err", err)
		problem(w, http.StatusInternalServerError, "Internal error", "Something went wrong on our side. Request id: "+meta(r).id, nil)
	}
}

var errBadRequest = errors.New("bad request")

const maxBody = 1 << 20

// decode reads a JSON body strictly (unknown fields are errors).
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: invalid JSON body: %s", errBadRequest, err.Error())
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// list is the envelope for collections.
type list[T any] struct {
	Data       []T    `json:"data"`
	NextCursor string `json:"next_cursor,omitempty"`
}

func ts(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}
