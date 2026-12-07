package api

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

const v1 = "/api/v1"

func res(parts ...string) string { return "lk:latchkey/" + strings.Join(parts, "/") }

const act = "latchkey:"

func (s *Server) register() {
	// --- me ---
	s.handle("GET "+v1+"/me", func(w http.ResponseWriter, r *http.Request) {
		m := meta(r)
		out := map[string]any{"principal": m.principal, "scopes": m.scopes, "ip": m.ip.String()}
		if id, ok := strings.CutPrefix(m.principal, "user:"); ok {
			if u, err := s.svc.GetUser(r.Context(), id); err == nil {
				out["username"], out["display_name"], out["user_id"] = u.Username, u.DisplayName, u.ID
				if a := core.AvatarURL(u); a != "" {
					out["avatar_url"] = a
				}
			}
		}
		if m.session != nil {
			out["csrf"], out["auth_method"], out["acr"] = m.csrf, "session", m.session.ACR
		}
		writeJSON(w, 200, out)
	})

	// --- users ---
	s.handle("GET "+v1+"/users", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"users.read", res("users")) {
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		us, err := s.svc.ListUsers(r.Context(), store.UserFilter{Status: q.Get("status"), Query: q.Get("q"), After: q.Get("cursor"), Limit: limit})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out := list[userOut]{Data: make([]userOut, 0, len(us))}
		for _, u := range us {
			out.Data = append(out.Data, toUser(u))
		}
		if limit <= 0 {
			limit = 50
		}
		if len(us) == limit {
			out.NextCursor = us[len(us)-1].ID
		}
		writeJSON(w, 200, out)
	})
	s.handle("POST "+v1+"/users", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username    string         `json:"username"`
			Email       string         `json:"email"`
			DisplayName string         `json:"display_name"`
			GivenName   string         `json:"given_name"`
			FamilyName  string         `json:"family_name"`
			Attributes  map[string]any `json:"attributes"`
		}
		if !s.allow(w, r, act+"users.write", res("users")) || !s.body(w, r, &in) {
			return
		}
		u, err := s.svc.CreateUser(r.Context(), s.actor(r), core.NewUser{Username: in.Username, Email: in.Email,
			DisplayName: in.DisplayName, GivenName: in.GivenName, FamilyName: in.FamilyName, Attributes: in.Attributes})
		s.reply(w, r, 201, toUser(u), err)
	})
	s.handle("GET "+v1+"/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.allow(w, r, act+"users.read", res("users", id)) {
			return
		}
		u, err := s.svc.GetUser(r.Context(), id)
		s.reply(w, r, 200, toUser(u), err)
	})
	s.handle("PATCH "+v1+"/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in struct {
			Version     int            `json:"version"`
			Username    *string        `json:"username"`
			Email       *string        `json:"email"`
			DisplayName *string        `json:"display_name"`
			GivenName   *string        `json:"given_name"`
			FamilyName  *string        `json:"family_name"`
			Attributes  map[string]any `json:"attributes"`
		}
		if !s.allow(w, r, act+"users.write", res("users", id)) || !s.body(w, r, &in) || !requireVersion(w, in.Version) {
			return
		}
		u, err := s.svc.UpdateUser(r.Context(), s.actor(r), id, core.UserPatch{Version: in.Version, Username: in.Username, Email: in.Email,
			DisplayName: in.DisplayName, GivenName: in.GivenName, FamilyName: in.FamilyName, Attributes: in.Attributes})
		s.reply(w, r, 200, toUser(u), err)
	})
	s.handle("PUT "+v1+"/users/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
		}
		if !s.allow(w, r, act+"users.status", res("users", id)) || !s.body(w, r, &in) {
			return
		}
		if "user:"+id == meta(r).principal && in.Status != "active" {
			problem(w, http.StatusUnprocessableEntity, "Invalid input", "You cannot disable or lock your own account.", nil)
			return
		}
		u, err := s.svc.SetUserStatus(r.Context(), s.actor(r), id, in.Status, in.Reason)
		s.reply(w, r, 200, toUser(u), err)
	})
	s.handle("PUT "+v1+"/users/{id}/password", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in struct {
			Password string `json:"password"`
		}
		if !s.allow(w, r, act+"users.write", res("users", id)) || !s.body(w, r, &in) {
			return
		}
		if !s.needAuth(w) {
			return
		}
		// An admin-set password ends the user's sessions; setting your own keeps them.
		s.noContent(w, r, s.auth.SetPassword(r.Context(), s.actor(r), id, in.Password, "user:"+id != meta(r).principal))
	})
	s.handle("GET "+v1+"/users/{id}/credentials", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.allow(w, r, act+"users.read", res("users", id)) || !s.needAuth(w) {
			return
		}
		cs, err := s.auth.Credentials(r.Context(), id)
		s.reply(w, r, 200, list[core.CredentialInfo]{Data: cs}, err)
	})
	s.handle("DELETE "+v1+"/users/{id}/credentials/{cred}", func(w http.ResponseWriter, r *http.Request) {
		id, cred := r.PathValue("id"), r.PathValue("cred")
		if !s.allow(w, r, act+"users.write", res("users", id)) || !s.needAuth(w) {
			return
		}
		if cred == "recovery" {
			s.noContent(w, r, s.auth.RemoveRecoveryCodes(r.Context(), s.actor(r), id))
			return
		}
		s.noContent(w, r, s.auth.RemoveCredential(r.Context(), s.actor(r), id, cred))
	})
	s.handle("GET "+v1+"/users/{id}/avatar", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if "user:"+id != meta(r).principal && !s.allow(w, r, act+"users.read", res("users", id)) {
			return
		}
		img, at, err := s.svc.Avatar(r.Context(), id)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		etag := fmt.Sprintf(`"%d"`, at.UnixNano())
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "private, max-age=86400")
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(img)
	})
	s.handle("PUT "+v1+"/users/{id}/avatar", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if "user:"+id != meta(r).principal && !s.allow(w, r, act+"users.write", res("users", id)) {
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, core.MaxAvatarUpload+1))
		if err != nil || len(data) > core.MaxAvatarUpload {
			problem(w, http.StatusRequestEntityTooLarge, "Image too large", "Use an image of at most 5 MB.", nil)
			return
		}
		s.noContent(w, r, s.svc.SetAvatar(r.Context(), s.actor(r), id, data))
	})
	s.handle("DELETE "+v1+"/users/{id}/avatar", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if "user:"+id != meta(r).principal && !s.allow(w, r, act+"users.write", res("users", id)) {
			return
		}
		s.noContent(w, r, s.svc.RemoveAvatar(r.Context(), s.actor(r), id))
	})
	s.handle("GET "+v1+"/users/{id}/groups", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.allow(w, r, act+"users.read", res("users", id)) {
			return
		}
		gs, err := s.svc.EffectiveGroups(r.Context(), id)
		if gs == nil {
			gs = []string{}
		}
		s.reply(w, r, 200, map[string]any{"effective_groups": gs}, err)
	})
	s.handle("DELETE "+v1+"/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.allow(w, r, act+"users.write", res("users", id)) {
			return
		}
		if "user:"+id == meta(r).principal {
			problem(w, http.StatusUnprocessableEntity, "Invalid input", "You cannot delete your own account.", nil)
			return
		}
		s.noContent(w, r, s.svc.DeleteUser(r.Context(), s.actor(r), id))
	})

	// --- groups ---
	s.handle("GET "+v1+"/groups", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"groups.read", res("groups")) {
			return
		}
		gs, err := s.svc.ListGroups(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		parents := map[string]string{}
		for _, g := range gs {
			parents[g.ID] = g.Slug
		}
		out := list[groupOut]{Data: make([]groupOut, 0, len(gs))}
		for _, g := range gs {
			out.Data = append(out.Data, toGroup(g, parents))
		}
		writeJSON(w, 200, out)
	})
	s.handle("POST "+v1+"/groups", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Slug        string `json:"slug"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Parent      string `json:"parent"`
		}
		if !s.allow(w, r, act+"groups.write", res("groups")) || !s.body(w, r, &in) {
			return
		}
		g, err := s.svc.CreateGroup(r.Context(), s.actor(r), core.NewGroup{Slug: in.Slug, Name: in.Name, Description: in.Description, ParentSlug: in.Parent})
		s.reply(w, r, 201, toGroup(g, map[string]string{ptrOr(g.ParentID): in.Parent}), err)
	})
	s.handle("PATCH "+v1+"/groups/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in struct {
			Version     int     `json:"version"`
			Name        *string `json:"name"`
			Description *string `json:"description"`
			Parent      *string `json:"parent"`
		}
		if !s.allow(w, r, act+"groups.write", res("groups", slug)) || !s.body(w, r, &in) || !requireVersion(w, in.Version) {
			return
		}
		g, err := s.svc.UpdateGroup(r.Context(), s.actor(r), slug, core.GroupPatch{Version: in.Version, Name: in.Name, Description: in.Description, ParentSlug: in.Parent})
		parent := ""
		if in.Parent != nil {
			parent = *in.Parent
		}
		s.reply(w, r, 200, toGroup(g, map[string]string{ptrOr(g.ParentID): parent}), err)
	})
	s.handle("DELETE "+v1+"/groups/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"groups.write", res("groups", slug)) {
			return
		}
		s.noContent(w, r, s.svc.DeleteGroup(r.Context(), s.actor(r), slug))
	})
	s.handle("GET "+v1+"/groups/{slug}/members", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"groups.read", res("groups", slug)) {
			return
		}
		ms, err := s.svc.GroupMembers(r.Context(), slug)
		s.reply(w, r, 200, list[core.Member]{Data: ms}, err)
	})
	s.handle("PUT "+v1+"/groups/{slug}/members/{user}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in struct {
			ExpiresAt *time.Time `json:"expires_at"`
		}
		if !s.allow(w, r, act+"groups.members", res("groups", slug)) || !s.optionalBody(w, r, &in) {
			return
		}
		s.noContent(w, r, s.svc.AddMember(r.Context(), s.actor(r), slug, r.PathValue("user"), in.ExpiresAt))
	})
	s.handle("DELETE "+v1+"/groups/{slug}/members/{user}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"groups.members", res("groups", slug)) {
			return
		}
		s.noContent(w, r, s.svc.RemoveMember(r.Context(), s.actor(r), slug, r.PathValue("user")))
	})

	// --- apps ---
	s.handle("GET "+v1+"/apps", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"apps.read", res("apps")) {
			return
		}
		as, err := s.svc.ListApps(r.Context())
		out := list[appOut]{Data: make([]appOut, 0, len(as))}
		for _, a := range as {
			out.Data = append(out.Data, toApp(a))
		}
		s.reply(w, r, 200, out, err)
	})
	s.handle("POST "+v1+"/apps", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Slug        string    `json:"slug"`
			Name        string    `json:"name"`
			Hosts       []string  `json:"hosts"`
			LaunchURL   string    `json:"launch_url"`
			Icon        string    `json:"icon"`
			Description string    `json:"description"`
			Category    string    `json:"category"`
			AccountKey  string    `json:"account_key"`
			Roles       []roleOut `json:"roles"`
		}
		if !s.allow(w, r, act+"apps.write", res("apps")) || !s.body(w, r, &in) {
			return
		}
		roles := make([]core.RoleSpec, 0, len(in.Roles))
		for _, ro := range in.Roles {
			roles = append(roles, core.RoleSpec{Slug: ro.Slug, Name: ro.Name, Description: ro.Description, Actions: ro.Actions, Default: ro.Default})
		}
		a, err := s.svc.CreateApp(r.Context(), s.actor(r), core.NewApp{Slug: in.Slug, Name: in.Name, Hosts: in.Hosts, LaunchURL: in.LaunchURL,
			Icon: in.Icon, Description: in.Description, Category: in.Category, AccountKey: in.AccountKey, Roles: roles})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.writeApp(w, r, 201, a)
	})
	s.handle("GET "+v1+"/apps/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"apps.read", res("apps", slug)) {
			return
		}
		a, err := s.svc.GetApp(r.Context(), slug)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.writeApp(w, r, 200, a)
	})
	s.handle("PUT "+v1+"/apps/{slug}/hosts", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in struct {
			Hosts []string `json:"hosts"`
		}
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) || !s.body(w, r, &in) {
			return
		}
		s.noContent(w, r, s.svc.SetAppHosts(r.Context(), s.actor(r), slug, in.Hosts))
	})
	s.handle("PUT "+v1+"/apps/{slug}/roles/{role}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in roleOut
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) || !s.body(w, r, &in) {
			return
		}
		in.Slug = r.PathValue("role")
		s.noContent(w, r, s.svc.PutAppRole(r.Context(), s.actor(r), slug, core.RoleSpec{Slug: in.Slug, Name: in.Name,
			Description: in.Description, Actions: in.Actions, Default: in.Default}))
	})
	s.handle("GET "+v1+"/apps/{slug}/route-rules", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"apps.read", res("apps", slug)) {
			return
		}
		a, err := s.svc.GetApp(r.Context(), slug)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		rs, err := s.svc.GetRouteSettings(r.Context(), a.ID)
		s.reply(w, r, 200, rs, err)
	})
	s.handle("PUT "+v1+"/apps/{slug}/route-rules", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in core.RouteSettings
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) || !s.body(w, r, &in) {
			return
		}
		s.noContent(w, r, s.svc.SetRouteSettings(r.Context(), s.actor(r), slug, in))
	})
	s.handle("GET "+v1+"/apps/{slug}/oidc", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"apps.read", res("apps", slug)) {
			return
		}
		c, err := s.svc.GetOIDCClient(r.Context(), slug)
		s.reply(w, r, 200, s.oidcOut(c, ""), err)
	})
	s.handle("PUT "+v1+"/apps/{slug}/oidc", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in core.OIDCClientInput
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) || !s.body(w, r, &in) {
			return
		}
		c, secret, err := s.svc.SetOIDCClient(r.Context(), s.actor(r), slug, in)
		s.reply(w, r, 200, s.oidcOut(c, secret), err)
	})
	s.handle("POST "+v1+"/apps/{slug}/oidc/secret", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) {
			return
		}
		secret, err := s.svc.RotateOIDCSecret(r.Context(), s.actor(r), slug)
		s.reply(w, r, 200, map[string]string{"client_secret": secret}, err)
	})
	s.handle("DELETE "+v1+"/apps/{slug}/oidc", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) {
			return
		}
		s.noContent(w, r, s.svc.DeleteOIDCClient(r.Context(), s.actor(r), slug))
	})
	s.handle("DELETE "+v1+"/apps/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"apps.write", res("apps", slug)) {
			return
		}
		if slug == core.AdminApp {
			problem(w, http.StatusUnprocessableEntity, "Invalid input", "The built-in latchkey app cannot be deleted.", nil)
			return
		}
		s.noContent(w, r, s.svc.DeleteApp(r.Context(), s.actor(r), slug))
	})

	// --- zones ---
	s.handle("GET "+v1+"/zones", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"zones.read", res("zones")) {
			return
		}
		zs, err := s.svc.ListZones(r.Context())
		out := list[zoneOut]{Data: make([]zoneOut, 0, len(zs))}
		for _, z := range zs {
			out.Data = append(out.Data, toZone(z))
		}
		s.reply(w, r, 200, out, err)
	})
	s.handle("POST "+v1+"/zones", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Slug  string   `json:"slug"`
			Name  string   `json:"name"`
			CIDRs []string `json:"cidrs"`
		}
		if !s.allow(w, r, act+"zones.write", res("zones")) || !s.body(w, r, &in) {
			return
		}
		z, err := s.svc.CreateZone(r.Context(), s.actor(r), core.NewZone{Slug: in.Slug, Name: in.Name, CIDRs: in.CIDRs})
		s.reply(w, r, 201, toZone(z), err)
	})
	s.handle("PUT "+v1+"/zones/{slug}/cidrs", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in struct {
			Version int      `json:"version"`
			CIDRs   []string `json:"cidrs"`
		}
		if !s.allow(w, r, act+"zones.write", res("zones", slug)) || !s.body(w, r, &in) || !requireVersion(w, in.Version) {
			return
		}
		z, err := s.svc.SetZoneCIDRs(r.Context(), s.actor(r), slug, in.Version, in.CIDRs)
		s.reply(w, r, 200, toZone(z), err)
	})

	// --- grants ---
	s.handle("GET "+v1+"/grants", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"grants.read", res("grants")) {
			return
		}
		gs, err := s.svc.ListGrants(r.Context(), r.URL.Query().Get("principal"), r.URL.Query().Get("app"))
		out := list[grantOut]{Data: make([]grantOut, 0, len(gs))}
		for _, g := range gs {
			out.Data = append(out.Data, toGrant(g))
		}
		s.reply(w, r, 200, out, err)
	})
	s.handle("POST "+v1+"/grants", func(w http.ResponseWriter, r *http.Request) {
		var in grantIn
		if !s.body(w, r, &in) || !s.allow(w, r, act+"grants.write", res("grants", in.App)) {
			return
		}
		if r.URL.Query().Get("dry_run") == "true" {
			sim, err := s.svc.Simulate(r.Context(), core.ProposedChange{AddGrants: []core.NewGrant{in.toCore()}})
			s.reply(w, r, 200, sim, err)
			return
		}
		g, err := s.svc.CreateGrant(r.Context(), s.actor(r), in.toCore())
		s.reply(w, r, 201, toGrant(g), err)
	})
	s.handle("DELETE "+v1+"/grants/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.allow(w, r, act+"grants.write", res("grants")) {
			return
		}
		s.noContent(w, r, s.svc.DeleteGrant(r.Context(), s.actor(r), id))
	})

	// --- policies ---
	s.handle("GET "+v1+"/policies", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"policies.read", res("policies")) {
			return
		}
		ps, err := s.svc.ListPolicies(r.Context())
		out := list[policyOut]{Data: make([]policyOut, 0, len(ps))}
		for _, p := range ps {
			out.Data = append(out.Data, toPolicy(p))
		}
		s.reply(w, r, 200, out, err)
	})
	s.handle("POST "+v1+"/policies", func(w http.ResponseWriter, r *http.Request) {
		var in policyIn
		if !s.allow(w, r, act+"policies.write", res("policies")) || !s.body(w, r, &in) {
			return
		}
		p, err := s.svc.PutPolicy(r.Context(), s.actor(r), in.toAuthz(""), 0)
		s.reply(w, r, 201, toPolicy(p), err)
	})
	s.handle("PUT "+v1+"/policies/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var in policyIn
		if !s.allow(w, r, act+"policies.write", res("policies", id)) || !s.body(w, r, &in) || !requireVersion(w, in.Version) {
			return
		}
		p, err := s.svc.PutPolicy(r.Context(), s.actor(r), in.toAuthz(id), in.Version)
		s.reply(w, r, 200, toPolicy(p), err)
	})
	s.handle("DELETE "+v1+"/policies/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.allow(w, r, act+"policies.write", res("policies", id)) {
			return
		}
		s.noContent(w, r, s.svc.DeletePolicy(r.Context(), s.actor(r), id))
	})

	// --- access: explain & simulate ---
	s.handle("POST "+v1+"/access/explain", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Subject  string        `json:"subject"` // user:<id> | sa:<slug>
			Action   string        `json:"action"`
			Resource string        `json:"resource"`
			Context  authz.Context `json:"context"`
			IP       string        `json:"ip"`
		}
		if !s.allow(w, r, act+"grants.read", res("access")) || !s.body(w, r, &in) {
			return
		}
		if in.Action == "" && in.Resource != "" {
			in.Action = authz.AppOf(in.Resource) + ":access"
		}
		if in.IP != "" {
			ip, err := netip.ParseAddr(in.IP)
			if err != nil {
				problem(w, 422, "Invalid input", "", []FieldError{{Field: "ip", Message: "is not an IP address"}})
				return
			}
			in.Context.IP = ip
		}
		d, err := s.dec.Decide(r.Context(), in.Subject, in.Action, in.Resource, in.Context)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{"allowed": d.Allowed, "reason": d.Reason, "explanation": d.Explain(),
			"matched": d.Matched, "considered": d.Considered, "obligations": d.Obligations})
	})
	s.handle("GET "+v1+"/access/matrix", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"grants.read", res("access")) {
			return
		}
		mx, err := s.svc.AccessMatrix(r.Context())
		s.reply(w, r, 200, mx, err)
	})
	s.handle("POST "+v1+"/access/simulate", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			AddGrants       []grantIn  `json:"add_grants"`
			RemoveGrantIDs  []string   `json:"remove_grant_ids"`
			PutPolicies     []policyIn `json:"put_policies"`
			RemovePolicyIDs []string   `json:"remove_policy_ids"`
		}
		if !s.allow(w, r, act+"grants.read", res("access")) || !s.body(w, r, &in) {
			return
		}
		ch := core.ProposedChange{RemoveGrantIDs: in.RemoveGrantIDs, RemovePolicyIDs: in.RemovePolicyIDs}
		for _, g := range in.AddGrants {
			ch.AddGrants = append(ch.AddGrants, g.toCore())
		}
		for _, p := range in.PutPolicies {
			ch.PutPolicies = append(ch.PutPolicies, p.toAuthz(p.ID))
		}
		sim, err := s.svc.Simulate(r.Context(), ch)
		s.reply(w, r, 200, sim, err)
	})

	// --- service accounts & API keys ---
	s.handle("GET "+v1+"/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"service_accounts.read", res("service_accounts")) {
			return
		}
		sas, err := s.svc.ListServiceAccounts(r.Context())
		out := list[saOut]{Data: make([]saOut, 0, len(sas))}
		for _, x := range sas {
			out.Data = append(out.Data, toSA(x))
		}
		s.reply(w, r, 200, out, err)
	})
	s.handle("POST "+v1+"/service-accounts", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Slug        string `json:"slug"`
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if !s.allow(w, r, act+"service_accounts.write", res("service_accounts")) || !s.body(w, r, &in) {
			return
		}
		sa, err := s.svc.CreateServiceAccount(r.Context(), s.actor(r), in.Slug, in.Name, in.Description)
		s.reply(w, r, 201, toSA(sa), err)
	})
	s.handle("PUT "+v1+"/service-accounts/{slug}/disabled", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		var in struct {
			Disabled bool `json:"disabled"`
		}
		if !s.allow(w, r, act+"service_accounts.write", res("service_accounts", slug)) || !s.body(w, r, &in) {
			return
		}
		sa, err := s.svc.SetServiceAccountDisabled(r.Context(), s.actor(r), slug, in.Disabled)
		s.reply(w, r, 200, toSA(sa), err)
	})
	s.handle("DELETE "+v1+"/service-accounts/{slug}", func(w http.ResponseWriter, r *http.Request) {
		slug := r.PathValue("slug")
		if !s.allow(w, r, act+"service_accounts.write", res("service_accounts", slug)) {
			return
		}
		s.noContent(w, r, s.svc.DeleteServiceAccount(r.Context(), s.actor(r), slug))
	})
	s.handle("GET "+v1+"/api-keys", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"api_keys.read", res("api_keys")) {
			return
		}
		ks, err := s.svc.ListAPIKeys(r.Context(), r.URL.Query().Get("owner"))
		out := list[keyOut]{Data: make([]keyOut, 0, len(ks))}
		for _, k := range ks {
			out.Data = append(out.Data, toKey(k))
		}
		s.reply(w, r, 200, out, err)
	})
	s.handle("POST "+v1+"/api-keys", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Owner      string   `json:"owner"`
			Name       string   `json:"name"`
			Scopes     []string `json:"scopes"`
			TTLSeconds int64    `json:"ttl_seconds"`
		}
		if !s.allow(w, r, act+"api_keys.write", res("api_keys")) || !s.body(w, r, &in) {
			return
		}
		k, token, err := s.svc.CreateAPIKey(r.Context(), s.actor(r), core.NewAPIKey{Owner: in.Owner, Name: in.Name, Scopes: in.Scopes,
			TTL: time.Duration(in.TTLSeconds) * time.Second})
		out := toKey(k)
		out.Token = token
		s.reply(w, r, 201, out, err)
	})
	s.handle("DELETE "+v1+"/api-keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"api_keys.write", res("api_keys")) {
			return
		}
		s.noContent(w, r, s.svc.RevokeAPIKey(r.Context(), s.actor(r), r.PathValue("id")))
	})

	// --- audit ---
	s.handle("GET "+v1+"/audit", func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, r, act+"audit.read", res("audit")) {
			return
		}
		q := r.URL.Query()
		before, _ := strconv.ParseInt(q.Get("cursor"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		evs, err := s.svc.ListAudit(r.Context(), store.AuditFilter{TargetType: q.Get("target_type"), TargetID: q.Get("target_id"),
			Actor: q.Get("actor"), Action: q.Get("action"), Before: before, Limit: limit})
		out := list[auditOut]{Data: make([]auditOut, 0, len(evs))}
		for _, e := range evs {
			out.Data = append(out.Data, toAudit(e))
		}
		if len(evs) > 0 {
			out.NextCursor = strconv.FormatInt(evs[len(evs)-1].Seq, 10)
		}
		s.reply(w, r, 200, out, err)
	})
}

type grantIn struct {
	Principal  string         `json:"principal"`
	App        string         `json:"app"`
	Roles      []string       `json:"roles"`
	Deny       bool           `json:"deny"`
	Conditions map[string]any `json:"conditions"`
	ExpiresAt  *time.Time     `json:"expires_at"`
}

func (g grantIn) toCore() core.NewGrant {
	return core.NewGrant{Principal: g.Principal, App: g.App, Roles: g.Roles, Deny: g.Deny, Conditions: g.Conditions, ExpiresAt: g.ExpiresAt}
}

type policyIn struct {
	ID          string            `json:"id"`
	Version     int               `json:"version"`
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	AttachedTo  string            `json:"attached_to"`
	Description string            `json:"description"`
	Statements  []authz.Statement `json:"statements"`
}

func (p policyIn) toAuthz(id string) authz.Policy {
	return authz.Policy{ID: id, Name: p.Name, Kind: authz.Kind(p.Kind), AttachedTo: p.AttachedTo, Statements: p.Statements}
}

func (s *Server) writeApp(w http.ResponseWriter, r *http.Request, status int, a core.App) {
	out := toApp(a)
	var err error
	if out.Hosts, err = s.svc.AppHosts(r.Context(), a.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	roles, err := s.svc.AppRoles(r.Context(), a.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, ro := range roles {
		out.Roles = append(out.Roles, roleOut{ro.Slug, ro.Name, ro.Description, ro.Actions, ro.IsDefault})
	}
	writeJSON(w, status, out)
}

func (s *Server) body(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := decode(r, v); err != nil {
		s.fail(w, r, err)
		return false
	}
	return true
}

// optionalBody accepts an empty body.
func (s *Server) optionalBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength == 0 {
		return true
	}
	return s.body(w, r, v)
}

func requireVersion(w http.ResponseWriter, v int) bool {
	if v <= 0 {
		problem(w, http.StatusUnprocessableEntity, "Invalid input", "Send the version you read, so concurrent edits are detected.",
			[]FieldError{{Field: "version", Message: "is required"}})
		return false
	}
	return true
}

func (s *Server) reply(w http.ResponseWriter, r *http.Request, status int, v any, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, status, v)
}

func (s *Server) noContent(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func ptrOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Server) needAuth(w http.ResponseWriter) bool {
	if s.auth == nil {
		problem(w, http.StatusNotImplemented, "Not available", "Sign-in management is not enabled on this server.", nil)
		return false
	}
	return true
}

// oidcOut shows a client with everything an app's settings page needs.
func (s *Server) oidcOut(c core.OIDCClient, secret string) map[string]any {
	out := map[string]any{"client_id": c.ClientID, "public": c.Public, "redirect_uris": c.RedirectURIs,
		"post_logout_redirect_uris": c.LogoutURIs, "issuer": s.issuer,
		"discovery_url":          s.issuer + "/.well-known/openid-configuration",
		"authorization_endpoint": s.issuer + "/oauth2/authorize", "token_endpoint": s.issuer + "/oauth2/token",
		"userinfo_endpoint": s.issuer + "/oauth2/userinfo", "end_session_endpoint": s.issuer + "/oauth2/end_session",
		"scopes": "openid profile email groups (+ offline_access for refresh tokens)"}
	if secret != "" {
		out["client_secret"] = secret
	}
	return out
}
