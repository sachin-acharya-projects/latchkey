package core

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// App is the domain view of an app.
type App = store.App

// RoleSpec defines one app role.
type RoleSpec struct {
	Slug        string
	Name        string
	Description string
	Actions     []string // each must be "<app>:<verb>" or "<app>:*"
	Default     bool
}

// NewApp is the input for CreateApp. The slug is permanent: policies and
// resources refer to the app as "lk:<slug>" and actions as "<slug>:…".
type NewApp struct {
	Slug        string
	Name        string
	Hosts       []string
	LaunchURL   string
	Icon        string
	Description string
	Category    string
	AccountKey  string // username | stable_id | email (default stable_id)
	Roles       []RoleSpec
}

func checkHost(c *checker, field, h string) {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || strings.Contains(h, "/") || strings.Contains(h, ":") && net.ParseIP(h) == nil {
		c.add(field, "%q must be a bare host name like jellyfin.example.com (no scheme, path or port)", h)
		return
	}
	for _, label := range strings.Split(strings.TrimPrefix(h, "*."), ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") || strings.ContainsFunc(label, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-'
		}) {
			c.add(field, "%q is not a valid host name", h)
			return
		}
	}
}

func checkRoles(c *checker, slug string, roles []RoleSpec) {
	seen := map[string]bool{}
	for i, r := range roles {
		f := "roles[" + itoa(i) + "]"
		checkSlug(c, f+".slug", r.Slug)
		if seen[r.Slug] {
			c.add(f+".slug", "duplicate role %q", r.Slug)
		}
		seen[r.Slug] = true
		for _, act := range r.Actions {
			if !strings.HasPrefix(act, slug+":") || len(act) == len(slug)+1 {
				c.add(f+".actions", "%q must look like %s:<action> (actions belong to their app)", act, slug)
			}
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// CreateApp stores an app with its hosts and roles. Every app gets the
// action "<slug>:access" and, if no roles are given, a default "user" role.
func (s *Service) CreateApp(ctx context.Context, a Actor, in NewApp) (App, error) {
	var c checker
	checkSlug(&c, "slug", in.Slug)
	if in.Name == "" {
		c.add("name", "is required")
	}
	for i, h := range in.Hosts {
		checkHost(&c, "hosts["+itoa(i)+"]", h)
	}
	switch in.AccountKey {
	case "", "username", "stable_id", "email":
	default:
		c.add("account_key", "must be username, stable_id or email")
	}
	roles := in.Roles
	if len(roles) == 0 {
		roles = []RoleSpec{{Slug: "user", Name: "User", Actions: []string{}, Default: true}}
	}
	checkRoles(&c, in.Slug, roles)
	if err := c.err(); err != nil {
		return App{}, err
	}
	app := App{RealmID: s.realm, Slug: in.Slug, Name: in.Name, Icon: in.Icon, LaunchURL: in.LaunchURL,
		Description: in.Description, Category: in.Category, AccountKey: in.AccountKey, Enabled: true}
	err := s.do(ctx, a, change{action: "app.created", targetType: "app", targetID: func() string { return app.ID }, access: true,
		data: func() map[string]any { return map[string]any{"slug": app.Slug, "hosts": in.Hosts} }},
		func(q *store.Queries) error {
			if err := q.CreateApp(ctx, &app); err != nil {
				return err
			}
			if err := q.SetAppHosts(ctx, s.realm, app.ID, in.Hosts); err != nil {
				return err
			}
			if err := q.UpsertAppAction(ctx, store.AppAction{AppID: app.ID, Name: app.Slug + ":access", Description: "Use the app"}); err != nil {
				return err
			}
			for _, r := range roles {
				name := r.Name
				if name == "" {
					name = r.Slug
				}
				if err := q.UpsertAppRole(ctx, &store.AppRole{AppID: app.ID, Slug: r.Slug, Name: name, Description: r.Description,
					Actions: r.Actions, IsDefault: r.Default}); err != nil {
					return err
				}
			}
			return nil
		})
	return app, conflictField(err,
		conflict{"host", "hosts", "one of the hosts already belongs to another app"},
		conflict{"slug", "slug", "is already used by another app"})
}

// SetAppHosts replaces the hosts an app answers to.
func (s *Service) SetAppHosts(ctx context.Context, a Actor, slug string, hosts []string) error {
	var c checker
	for i, h := range hosts {
		checkHost(&c, "hosts["+itoa(i)+"]", h)
	}
	if err := c.err(); err != nil {
		return err
	}
	var id string
	err := s.do(ctx, a, change{action: "app.hosts_changed", targetType: "app", targetID: func() string { return id },
		data: func() map[string]any { return map[string]any{"hosts": hosts} }},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, slug)
			if err != nil {
				return err
			}
			id = app.ID
			return q.SetAppHosts(ctx, s.realm, app.ID, hosts)
		})
	return conflictField(err, conflict{"host", "hosts", "one of the hosts already belongs to another app"})
}

// PutAppRole creates or replaces one role of an app.
func (s *Service) PutAppRole(ctx context.Context, a Actor, appSlug string, r RoleSpec) error {
	var c checker
	checkRoles(&c, appSlug, []RoleSpec{r})
	if err := c.err(); err != nil {
		return err
	}
	var id string
	return s.do(ctx, a, change{action: "app.role_changed", targetType: "app", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"role": r.Slug, "actions": r.Actions} }},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, appSlug)
			if err != nil {
				return err
			}
			id = app.ID
			name := r.Name
			if name == "" {
				name = r.Slug
			}
			return q.UpsertAppRole(ctx, &store.AppRole{AppID: app.ID, Slug: r.Slug, Name: name, Description: r.Description, Actions: r.Actions, IsDefault: r.Default})
		})
}

// DeleteApp removes an app; its hosts, roles and grants go with it.
func (s *Service) DeleteApp(ctx context.Context, a Actor, slug string) error {
	var id string
	return s.do(ctx, a, change{action: "app.deleted", targetType: "app", targetID: func() string { return id }, access: true,
		data: func() map[string]any { return map[string]any{"slug": slug} }},
		func(q *store.Queries) error {
			app, err := q.GetAppBySlug(ctx, s.realm, slug)
			if err != nil {
				return err
			}
			id = app.ID
			return q.DeleteApp(ctx, s.realm, app.ID)
		})
}

// GetApp loads an app by slug.
func (s *Service) GetApp(ctx context.Context, slug string) (App, error) {
	return s.st.Q().GetAppBySlug(ctx, s.realm, slug)
}

// AppForHost resolves the app answering to a host (forward-auth).
func (s *Service) AppForHost(ctx context.Context, host string) (App, error) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return s.st.Q().GetAppByHost(ctx, s.realm, host)
}

// ListApps lists all apps.
func (s *Service) ListApps(ctx context.Context) ([]App, error) {
	return s.st.Q().ListApps(ctx, s.realm)
}

// AppHosts lists an app's hosts.
func (s *Service) AppHosts(ctx context.Context, appID string) ([]string, error) {
	return s.st.Q().AppHosts(ctx, appID)
}

// AppRoles lists an app's roles.
func (s *Service) AppRoles(ctx context.Context, appID string) ([]store.AppRole, error) {
	return s.st.Q().ListAppRoles(ctx, appID)
}
