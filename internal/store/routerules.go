package store

import "context"

// RouteRule is one forward-auth route rule of an app, in evaluation order.
type RouteRule struct {
	Name          string   `json:"name" yaml:"name"`
	Paths         []string `json:"paths" yaml:"paths"`
	Methods       []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	RequireHeader string   `json:"require_header,omitempty" yaml:"require_header,omitempty"`
	Zones         []string `json:"zones,omitempty" yaml:"zones,omitempty"`
	Mode          string   `json:"mode" yaml:"mode"`
	Verifier      string   `json:"verifier,omitempty" yaml:"verifier,omitempty"`
	Unmapped      string   `json:"unmapped,omitempty" yaml:"unmapped,omitempty"`
}

// NativeAuth configures how an app's own credentials are verified.
type NativeAuth struct {
	IntrospectURL   string `json:"introspect_url" yaml:"introspect_url"`
	UserField       string `json:"user_field" yaml:"user_field"`
	CacheSeconds    int    `json:"cache_seconds,omitempty" yaml:"cache_seconds,omitempty"`
	NegativeSeconds int    `json:"negative_seconds,omitempty" yaml:"negative_seconds,omitempty"`
}

// RouteRules returns an app's rules in order.
func (q *Queries) RouteRules(ctx context.Context, appID string) ([]RouteRule, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT name, paths, methods, require_header, zones, mode, verifier, unmapped
		FROM app_route_rules WHERE app_id=$1 ORDER BY position`, appID)
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (RouteRule, error) {
		var x RouteRule
		var paths, methods, zones JSON[[]string]
		err := r.Scan(&x.Name, &paths, &methods, &x.RequireHeader, &zones, &x.Mode, &x.Verifier, &x.Unmapped)
		x.Paths, x.Methods, x.Zones = paths.V, methods.V, zones.V
		return x, mapErr(err)
	})
}

// ReplaceRouteRules sets an app's rules (in the given order).
func (q *Queries) ReplaceRouteRules(ctx context.Context, appID string, rules []RouteRule) error {
	if _, err := q.q.ExecContext(ctx, `DELETE FROM app_route_rules WHERE app_id=$1`, appID); err != nil {
		return mapErr(err)
	}
	for i, r := range rules {
		nz := func(s []string) []string {
			if s == nil {
				return []string{}
			}
			return s
		}
		if _, err := q.q.ExecContext(ctx, `INSERT INTO app_route_rules (app_id, position, name, paths, methods, require_header, zones, mode, verifier, unmapped)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, appID, i, r.Name, J(nz(r.Paths)), J(nz(r.Methods)), r.RequireHeader, J(nz(r.Zones)),
			r.Mode, r.Verifier, r.Unmapped); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// GetNativeAuth returns an app's native-auth settings (ErrNotFound if none).
func (q *Queries) GetNativeAuth(ctx context.Context, appID string) (NativeAuth, error) {
	var n NativeAuth
	err := q.q.QueryRowContext(ctx, `SELECT introspect_url, user_field, cache_seconds, negative_seconds FROM app_native_auth WHERE app_id=$1`, appID).
		Scan(&n.IntrospectURL, &n.UserField, &n.CacheSeconds, &n.NegativeSeconds)
	return n, mapErr(err)
}

// SetNativeAuth stores (or with nil, removes) an app's native-auth settings.
func (q *Queries) SetNativeAuth(ctx context.Context, appID string, n *NativeAuth) error {
	if _, err := q.q.ExecContext(ctx, `DELETE FROM app_native_auth WHERE app_id=$1`, appID); err != nil {
		return mapErr(err)
	}
	if n == nil {
		return nil
	}
	_, err := q.q.ExecContext(ctx, `INSERT INTO app_native_auth (app_id, introspect_url, user_field, cache_seconds, negative_seconds) VALUES ($1,$2,$3,$4,$5)`,
		appID, n.IntrospectURL, n.UserField, n.CacheSeconds, n.NegativeSeconds)
	return mapErr(err)
}
