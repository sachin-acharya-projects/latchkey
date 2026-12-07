package fwdauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// serveRule handles requests matched by a non-session route rule. These
// are non-browser clients (CLIs, git, registries, mobile apps), so failures
// answer 401/403 and never redirect to a sign-in page.
func (h *Handler) serveRule(w http.ResponseWriter, r *http.Request, app core.App, rule *core.RouteRule, native *core.NativeAuth, ip netip.Addr) {
	ctx := r.Context()
	actx := authz.Context{IP: ip, Protocol: "fwdauth"} // not an interactive sign-in
	switch rule.Mode {
	case core.ModePublic:
		h.allow(w, r, app, "", actx)

	case core.ModeLatchkeyToken:
		token := bearerOrBasicPassword(r.Header.Get("Authorization"))
		if token == "" {
			challenge(w, "Basic")
			return
		}
		k, err := h.svc.AuthenticateAPIKey(ctx, token)
		if err != nil {
			challenge(w, "Basic")
			return
		}
		h.decideAndAllow(w, r, app, k.Owner, actx, rule)

	case core.ModeAppNative:
		if rule.Verifier == core.VerifierPassthrough {
			h.allow(w, r, app, "", actx) // zones and require_header were checked by the match
			return
		}
		cred := r.Header.Get("Authorization")
		if cred == "" || native == nil {
			// Basic, like the apps themselves: git and similar clients only
			// send credentials after a Basic challenge. Bearer clients send
			// their token up front anyway.
			challenge(w, "Basic")
			return
		}
		username, ok, err := h.introspect(ctx, app, native, cred)
		if err != nil {
			h.log.Warn("fwdauth: introspection failed", "app", app.Slug, "rule", rule.Name, "err", err)
			http.Error(w, "could not verify the credential with "+app.Name, http.StatusServiceUnavailable)
			return
		}
		if !ok {
			challenge(w, "Basic")
			return
		}
		u, err := h.svc.FindUser(ctx, username)
		if errors.Is(err, store.ErrNotFound) {
			if rule.Unmapped == "pass" {
				h.allow(w, r, app, "", actx)
				return
			}
			h.log.Info("fwdauth: app credential for unknown user", "app", app.Slug, "rule", rule.Name, "username", username)
			http.Error(w, "this "+app.Name+" account is not linked to a Latchkey user", http.StatusForbidden)
			return
		}
		if err != nil {
			h.fail(w, r, err)
			return
		}
		h.decideAndAllow(w, r, app, "user:"+u.ID, actx, rule)

	default:
		http.Error(w, "unsupported route rule", http.StatusInternalServerError)
	}
}

func (h *Handler) decideAndAllow(w http.ResponseWriter, r *http.Request, app core.App, principal string, actx authz.Context, rule *core.RouteRule) {
	d, err := h.dec.Decide(r.Context(), principal, app.Slug+":access", "lk:"+app.Slug, actx)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if !d.Allowed {
		h.log.Info("fwdauth: denied", "app", app.Slug, "rule", rule.Name, "principal", principal, "reason", d.Reason)
		http.Error(w, "no access to "+app.Name, http.StatusForbidden)
		return
	}
	h.allow(w, r, app, principal, actx)
}

func challenge(w http.ResponseWriter, scheme string) {
	w.Header().Set("WWW-Authenticate", scheme+` realm="latchkey"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
}

// bearerOrBasicPassword extracts a token from "Bearer X" or from the
// password of "Basic base64(user:X)" (how docker login sends credentials).
func bearerOrBasicPassword(h string) string {
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	if b, ok := strings.CutPrefix(h, "Basic "); ok {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b))
		if err != nil {
			return ""
		}
		_, pw, _ := strings.Cut(string(raw), ":")
		return pw
	}
	return ""
}

// introspect asks the app who owns credential, caching answers.
func (h *Handler) introspect(ctx context.Context, app core.App, n *core.NativeAuth, credential string) (string, bool, error) {
	sum := sha256.Sum256([]byte(app.ID + "\x00" + credential))
	key := string(sum[:])
	if e, ok := h.cache.get(key); ok {
		return e.username, e.ok, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.IntrospectURL, nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", credential)
	req.Header.Set("Accept", "application/json")
	res, err := h.client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = res.Body.Close() }()
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		h.cache.put(key, introEntry{ok: false}, time.Duration(n.NegativeSeconds)*time.Second)
		return "", false, nil
	case res.StatusCode < 200 || res.StatusCode > 299:
		return "", false, errors.New("introspection endpoint answered HTTP " + res.Status)
	}
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body); err != nil {
		return "", false, errors.New("introspection endpoint did not return JSON")
	}
	username, _ := body[n.UserField].(string)
	if username == "" {
		return "", false, errors.New("introspection response has no string field " + n.UserField)
	}
	h.cache.put(key, introEntry{username: username, ok: true}, time.Duration(n.CacheSeconds)*time.Second)
	return username, true, nil
}

type introEntry struct {
	username string
	ok       bool
	until    time.Time
}

// introCache is a small TTL cache keyed by a hash of the credential (the
// credential itself is never kept).
type introCache struct {
	mu sync.Mutex
	m  map[string]introEntry
}

const introCacheMax = 10000

func newIntroCache() *introCache { return &introCache{m: map[string]introEntry{}} }

func (c *introCache) get(k string) (introEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || time.Now().After(e.until) {
		delete(c.m, k)
		return introEntry{}, false
	}
	return e, true
}

func (c *introCache) put(k string, e introEntry, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	e.until = time.Now().Add(ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= introCacheMax {
		clear(c.m) // simple bound; entries are cheap to recompute
	}
	c.m[k] = e
}
