// Package fwdauth is the forward-auth endpoint for reverse proxies (Caddy
// forward_auth, Traefik forwardAuth, nginx auth_request). The proxy asks
// "may this request through?" and Latchkey answers with 200 plus identity
// headers, a redirect to sign in, or a refusal (docs/07-protocols/forward-auth.md).
package fwdauth

import (
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/httpx"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
	"github.com/sachin-acharya-projects/latchkey/internal/web"
)

// Identity headers set on allowed requests. Latchkey always sets every one
// of them (empty when unknown), so a client-supplied copy never survives
// Caddy's copy_headers.
var identityHeaders = []string{"Remote-User", "Remote-User-Id", "Remote-Email", "Remote-Name", "Remote-Groups", "Remote-Roles"}

// Handler answers forward-auth checks.
type Handler struct {
	svc     *core.Service
	auth    *core.Auth
	dec     *core.Decider
	proxies *httpx.Proxies
	login   *url.URL // e.g. https://auth.home.example/login
	log     *slog.Logger
	cache   *introCache
	client  *http.Client // for upstream introspection
}

// New returns the handler. externalURL is Latchkey's public URL.
func New(svc *core.Service, auth *core.Auth, dec *core.Decider, proxies *httpx.Proxies, externalURL *url.URL, log *slog.Logger) *Handler {
	login := *externalURL
	login.Path = "/login"
	return &Handler{svc: svc, auth: auth, dec: dec, proxies: proxies, login: &login, log: log, cache: newIntroCache(),
		client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func wantsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html") && r.Header.Get("X-Requested-With") == ""
}

// ServeHTTP implements GET /fwd/verify.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	proto, host, uri, _, ok := h.proxies.Forwarded(r)
	if !ok || host == "" {
		http.Error(w, "forward-auth requests must come from a trusted proxy with X-Forwarded-Host", http.StatusBadRequest)
		return
	}
	if proto == "" {
		proto = "https"
	}
	original := proto + "://" + host + uri
	ctx := r.Context()

	app, err := h.svc.AppForHost(ctx, host)
	if errors.Is(err, store.ErrNotFound) {
		h.page(w, r, http.StatusNotFound, "Not registered", "This address isn't registered in Latchkey.",
			"An administrator can add it with: latch apps add <name> -host "+hostOnly(host))
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if !app.Enabled {
		h.page(w, r, http.StatusForbidden, "Unavailable", app.Name+" is currently turned off.", "")
		return
	}

	method := r.Header.Get("X-Forwarded-Method")
	if method == "" {
		method = http.MethodGet
	}
	ip := h.proxies.ClientIP(r)
	rs, err := h.svc.GetRouteSettings(ctx, app.ID)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	rule := core.MatchRule(rs.Rules, method, uri, func(name string) bool { return r.Header.Get(name) != "" })
	if rule != nil && len(rule.Zones) > 0 && !slices.ContainsFunc(h.dec.Zones().Resolve(ip), func(z string) bool { return slices.Contains(rule.Zones, z) }) {
		h.log.Info("fwdauth: outside allowed zones", "app", app.Slug, "rule", rule.Name, "ip", ip.String())
		h.page(w, r, http.StatusForbidden, "Not from here", app.Name+" can't be reached this way from your network.", "")
		return
	}
	if rule != nil && rule.Mode != core.ModeSession {
		h.serveRule(w, r, app, rule, rs.NativeAuth, ip)
		return
	}

	signIn := func(stepUp bool) {
		if !wantsHTML(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="latchkey"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		u := *h.login
		q := url.Values{"rd": {original}}
		if stepUp {
			q.Set("stepup", "1")
		}
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	}

	c, err := r.Cookie(web.SessionCookie)
	if err != nil {
		signIn(false)
		return
	}
	sess, err := h.auth.LookupSession(ctx, c.Value)
	if err != nil {
		signIn(false)
		return
	}
	actx := authz.Context{IP: ip, Authenticated: true, AMR: sess.AMR, ACR: sess.ACR, AuthTime: sess.AuthTime, Protocol: "fwdauth"}
	principal := "user:" + sess.UserID
	d, err := h.dec.Decide(ctx, principal, app.Slug+":access", "lk:"+app.Slug, actx)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if !d.Allowed {
		if d.StepUp() {
			signIn(true)
			return
		}
		h.log.Info("fwdauth: denied", "app", app.Slug, "user", sess.UserID, "reason", d.Reason, "ip", ip.String())
		h.page(w, r, http.StatusForbidden, "No access", "Your account doesn't have access to "+app.Name+".",
			"If you think it should, ask an administrator. They can check why with: latch explain <you> "+app.Slug)
		return
	}
	h.allow(w, r, app, principal, actx)
}

// allow answers 200 with the identity headers of principal.
func (h *Handler) allow(w http.ResponseWriter, r *http.Request, app core.App, principal string, actx authz.Context) {
	ctx := r.Context()
	vals := map[string]string{}
	if principal != "" {
		roles, err := h.dec.RolesFor(ctx, principal, app.Slug, actx)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		vals["Remote-Groups"], vals["Remote-Roles"] = strings.Join(roles, ","), strings.Join(roles, ",")
		if id, ok := strings.CutPrefix(principal, "user:"); ok {
			u, err := h.svc.GetUser(ctx, id)
			if err != nil {
				h.fail(w, r, err)
				return
			}
			// Per-app usernames (AppIdentity) arrive in P2; until then the
			// global username is sent.
			vals["Remote-User"], vals["Remote-User-Id"], vals["Remote-Name"] = u.Username, u.ID, u.DisplayName
			if u.Email != nil {
				vals["Remote-Email"] = *u.Email
			}
		} else {
			vals["Remote-User"], vals["Remote-User-Id"], vals["Remote-Name"] = principal, principal, principal
		}
	}
	for _, name := range identityHeaders {
		w.Header().Set(name, vals[name])
	}
	w.WriteHeader(http.StatusOK)
}

func hostOnly(h string) string {
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

var pageTmpl = template.Must(template.New("p").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}} · Latchkey</title>
<style>body{font:16px/1.5 system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px;background:#f6f7f9;color:#1d2430}
main{max-width:420px;background:#fff;border:1px solid #dde2e8;border-radius:14px;padding:28px}h1{font-size:1.3rem;margin:0 0 8px}p{color:#5d6878}code{font-size:.85rem}
@media (prefers-color-scheme:dark){body{background:#11151b;color:#e6eaf0}main{background:#1a2029;border-color:#2c3440}p{color:#9aa6b6}}</style></head>
<body><main><h1>{{.Title}}</h1><p>{{.Body}}</p>{{if .Hint}}<p><code>{{.Hint}}</code></p>{{end}}</main></body></html>`))

func (h *Handler) page(w http.ResponseWriter, r *http.Request, status int, title, body, hint string) {
	if !wantsHTML(r) {
		http.Error(w, strings.ToLower(title)+": "+body, status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, map[string]string{"Title": title, "Body": body, "Hint": hint})
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	h.log.Error("fwdauth: check failed", "err", err)
	h.page(w, r, http.StatusInternalServerError, "Something went wrong", "Latchkey couldn't check your access. Please try again.", "")
}
