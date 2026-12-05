package store

import (
	"context"
	"time"
)

// App is a protected service (the single object replacing Authentik's
// application/provider/outpost trio). Protocol configs come in later phases.
type App struct {
	ID               string
	RealmID          string
	Slug             string
	Name             string
	Icon             string
	LaunchURL        string
	Description      string
	Category         string
	Blueprint        *string
	IdentityTemplate map[string]any
	AccountKey       string // username | stable_id | email
	AllowSelfRename  string // off | on | approval
	Enabled          bool
	ManagedBy        *string
	Version          int
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// AppRole is a named bundle of an app's actions.
type AppRole struct {
	ID          string
	AppID       string
	Slug        string
	Name        string
	Description string
	Actions     []string
	IsDefault   bool
	Mappings    map[string]any
}

// AppAction is an action an app defines ("<slug>:access" always exists).
type AppAction struct {
	AppID       string
	Name        string
	Description string
}

const appCols = `id, realm_id, slug, name, icon, launch_url, description, category, blueprint, identity_template,
	account_key, allow_self_rename, enabled, managed_by, version, created_at, updated_at`

func scanApp(row interface{ Scan(...any) error }) (App, error) {
	var a App
	var tmpl JSON[map[string]any]
	err := row.Scan(&a.ID, &a.RealmID, &a.Slug, &a.Name, &a.Icon, &a.LaunchURL, &a.Description, &a.Category,
		&a.Blueprint, &tmpl, &a.AccountKey, &a.AllowSelfRename, &a.Enabled, &a.ManagedBy, &a.Version, &a.CreatedAt, &a.UpdatedAt)
	if tmpl.V == nil {
		tmpl.V = map[string]any{}
	}
	a.IdentityTemplate = tmpl.V
	return a, mapErr(err)
}

func (a *App) defaults() {
	if a.IdentityTemplate == nil {
		a.IdentityTemplate = map[string]any{}
	}
	if a.AccountKey == "" {
		a.AccountKey = "stable_id"
	}
	if a.AllowSelfRename == "" {
		a.AllowSelfRename = "on"
	}
}

// CreateApp inserts an app.
func (q *Queries) CreateApp(ctx context.Context, a *App) error {
	if a.ID == "" {
		a.ID = NewID()
	}
	a.defaults()
	a.CreatedAt, a.UpdatedAt, a.Version = q.now(), q.now(), 1
	_, err := q.q.ExecContext(ctx, `INSERT INTO apps (`+appCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		a.ID, a.RealmID, a.Slug, a.Name, a.Icon, a.LaunchURL, a.Description, a.Category, a.Blueprint, J(a.IdentityTemplate),
		a.AccountKey, a.AllowSelfRename, a.Enabled, a.ManagedBy, a.Version, a.CreatedAt, a.UpdatedAt)
	return mapErr(err)
}

// GetApp loads an app by id.
func (q *Queries) GetApp(ctx context.Context, realm, id string) (App, error) {
	return scanApp(q.q.QueryRowContext(ctx, `SELECT `+appCols+` FROM apps WHERE realm_id=$1 AND id=$2`, realm, id))
}

// GetAppBySlug loads an app by slug.
func (q *Queries) GetAppBySlug(ctx context.Context, realm, slug string) (App, error) {
	return scanApp(q.q.QueryRowContext(ctx, `SELECT `+appCols+` FROM apps WHERE realm_id=$1 AND slug=$2`, realm, slug))
}

// GetAppByHost resolves the app answering to an exact host.
func (q *Queries) GetAppByHost(ctx context.Context, realm, host string) (App, error) {
	return scanApp(q.q.QueryRowContext(ctx, `SELECT `+prefixCols("a.", appCols)+` FROM apps a
		JOIN app_hosts h ON h.app_id = a.id WHERE h.realm_id=$1 AND h.host=$2`, realm, lower(host)))
}

// ListApps lists a realm's apps ordered by slug.
func (q *Queries) ListApps(ctx context.Context, realm string) ([]App, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+appCols+` FROM apps WHERE realm_id=$1 ORDER BY slug`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanApp)
}

// UpdateApp writes mutable fields with a version check.
func (q *Queries) UpdateApp(ctx context.Context, a *App) error {
	a.defaults()
	now := q.now()
	res, err := q.q.ExecContext(ctx, `UPDATE apps SET slug=$1, name=$2, icon=$3, launch_url=$4, description=$5, category=$6,
		blueprint=$7, identity_template=$8, account_key=$9, allow_self_rename=$10, enabled=$11, managed_by=$12,
		version=version+1, updated_at=$13 WHERE realm_id=$14 AND id=$15 AND version=$16`,
		a.Slug, a.Name, a.Icon, a.LaunchURL, a.Description, a.Category, a.Blueprint, J(a.IdentityTemplate),
		a.AccountKey, a.AllowSelfRename, a.Enabled, a.ManagedBy, now, a.RealmID, a.ID, a.Version)
	if err := checkOne(res, err, true); err != nil {
		return q.staleOrMissing(ctx, "apps", a.RealmID, a.ID, err)
	}
	a.Version++
	a.UpdatedAt = now
	return nil
}

// DeleteApp removes an app; hosts, roles, actions and grants cascade.
func (q *Queries) DeleteApp(ctx context.Context, realm, id string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM apps WHERE realm_id=$1 AND id=$2`, realm, id)
	return checkOne(res, err, false)
}

// SetAppHosts replaces an app's hosts. A host claimed by another app fails
// with ErrConflict.
func (q *Queries) SetAppHosts(ctx context.Context, realm, appID string, hosts []string) error {
	if _, err := q.q.ExecContext(ctx, `DELETE FROM app_hosts WHERE app_id=$1`, appID); err != nil {
		return mapErr(err)
	}
	for _, h := range hosts {
		if _, err := q.q.ExecContext(ctx, `INSERT INTO app_hosts (realm_id, host, app_id) VALUES ($1,$2,$3)`, realm, lower(h), appID); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// AppHosts lists an app's hosts.
func (q *Queries) AppHosts(ctx context.Context, appID string) ([]string, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT host FROM app_hosts WHERE app_id=$1 ORDER BY host`, appID)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (string, error) {
		var s string
		return s, mapErr(r.Scan(&s))
	})
}

// UpsertAppAction creates or updates an action.
func (q *Queries) UpsertAppAction(ctx context.Context, a AppAction) error {
	_, err := q.q.ExecContext(ctx, `INSERT INTO app_actions (app_id, name, description) VALUES ($1,$2,$3)
		ON CONFLICT (app_id, name) DO UPDATE SET description=excluded.description`, a.AppID, a.Name, a.Description)
	return mapErr(err)
}

// ListAppActions lists an app's actions by name.
func (q *Queries) ListAppActions(ctx context.Context, appID string) ([]AppAction, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT app_id, name, description FROM app_actions WHERE app_id=$1 ORDER BY name`, appID)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (AppAction, error) {
		var a AppAction
		return a, mapErr(r.Scan(&a.AppID, &a.Name, &a.Description))
	})
}

const roleCols = `id, app_id, slug, name, description, actions, is_default, mappings`

func scanRole(row interface{ Scan(...any) error }) (AppRole, error) {
	var r AppRole
	var acts JSON[[]string]
	var maps JSON[map[string]any]
	err := row.Scan(&r.ID, &r.AppID, &r.Slug, &r.Name, &r.Description, &acts, &r.IsDefault, &maps)
	r.Actions, r.Mappings = acts.V, maps.V
	if r.Actions == nil {
		r.Actions = []string{}
	}
	if r.Mappings == nil {
		r.Mappings = map[string]any{}
	}
	return r, mapErr(err)
}

// UpsertAppRole creates or updates a role by (app, slug).
func (q *Queries) UpsertAppRole(ctx context.Context, r *AppRole) error {
	if r.ID == "" {
		r.ID = NewID()
	}
	if r.Actions == nil {
		r.Actions = []string{}
	}
	if r.Mappings == nil {
		r.Mappings = map[string]any{}
	}
	err := q.q.QueryRowContext(ctx, `INSERT INTO app_roles (`+roleCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (app_id, slug) DO UPDATE SET name=excluded.name, description=excluded.description,
		  actions=excluded.actions, is_default=excluded.is_default, mappings=excluded.mappings
		RETURNING id`, r.ID, r.AppID, r.Slug, r.Name, r.Description, J(r.Actions), r.IsDefault, J(r.Mappings)).Scan(&r.ID)
	return mapErr(err)
}

// ListAppRoles lists an app's roles by slug.
func (q *Queries) ListAppRoles(ctx context.Context, appID string) ([]AppRole, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+roleCols+` FROM app_roles WHERE app_id=$1 ORDER BY slug`, appID)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanRole)
}

// AllAppRoles returns every role in the realm keyed by app slug (for
// compiling grants when policies load).
func (q *Queries) AllAppRoles(ctx context.Context, realm string) (map[string][]AppRole, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT a.slug, `+prefixCols("r.", roleCols)+` FROM app_roles r
		JOIN apps a ON a.id = r.app_id WHERE a.realm_id=$1 ORDER BY a.slug, r.slug`, realm)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]AppRole{}
	for rows.Next() {
		var slug string
		var r AppRole
		var acts JSON[[]string]
		var maps JSON[map[string]any]
		if err := rows.Scan(&slug, &r.ID, &r.AppID, &r.Slug, &r.Name, &r.Description, &acts, &r.IsDefault, &maps); err != nil {
			return nil, mapErr(err)
		}
		r.Actions, r.Mappings = acts.V, maps.V
		out[slug] = append(out[slug], r)
	}
	return out, mapErr(rows.Err())
}

// DeleteAppRole removes a role.
func (q *Queries) DeleteAppRole(ctx context.Context, appID, slug string) error {
	res, err := q.q.ExecContext(ctx, `DELETE FROM app_roles WHERE app_id=$1 AND slug=$2`, appID, slug)
	return checkOne(res, err, false)
}
