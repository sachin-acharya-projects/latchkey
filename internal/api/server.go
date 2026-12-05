// Package api is Latchkey's REST API (/api/v1). Every request is
// authenticated (API key now; sessions and OAuth tokens in P1) and every
// operation is authorized by the policy engine as an action on the built-in
// "latchkey" app, e.g. latchkey:users.write on lk:latchkey/users/<id>.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Server serves the REST API.
type Server struct {
	svc     *core.Service
	dec     *core.Decider
	log     *slog.Logger
	trusted []netip.Prefix
	mux     *http.ServeMux
	routes  []string // "METHOD /path", for the OpenAPI coverage test
}

// New builds the API. trustedProxies are CIDRs whose X-Forwarded-For is
// believed (Caddy on the Docker network).
func New(svc *core.Service, dec *core.Decider, log *slog.Logger, trustedProxies []string) (*Server, error) {
	s := &Server{svc: svc, dec: dec, log: log, mux: http.NewServeMux()}
	for _, c := range trustedProxies {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", c, err)
		}
		s.trusted = append(s.trusted, p)
	}
	s.register()
	return s, nil
}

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

// clientIP returns the caller's address. X-Forwarded-For is only believed
// when the direct peer is a trusted proxy; the right-most address that is
// not itself a trusted proxy is the client.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !s.isTrusted(peer) {
		return peer
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		a = a.Unmap()
		if !s.isTrusted(a) {
			return a
		}
		peer = a
	}
	return peer
}

func (s *Server) isTrusted(a netip.Addr) bool {
	for _, p := range s.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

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

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) bool {
	m := meta(r)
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
	d, err := s.dec.Decide(r.Context(), m.principal, action, resource, authz.Context{IP: m.ip, Protocol: "api"})
	if err != nil {
		s.fail(w, r, err)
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
