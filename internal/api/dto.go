package api

import (
	"fmt"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

type userOut struct {
	ID            string         `json:"id"`
	Username      string         `json:"username"`
	Email         *string        `json:"email"`
	EmailVerified bool           `json:"email_verified"`
	DisplayName   string         `json:"display_name"`
	GivenName     string         `json:"given_name"`
	FamilyName    string         `json:"family_name"`
	Status        string         `json:"status"`
	Attributes    map[string]any `json:"attributes"`
	LastLoginAt   *string        `json:"last_login_at"`
	AvatarURL     *string        `json:"avatar_url"` // nil = no picture (show initials)
	Version       int            `json:"version"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
}

func toUser(u core.User) userOut {
	var avatar *string
	if u.AvatarAt != nil {
		a := fmt.Sprintf("/api/v1/users/%s/avatar?v=%d", u.ID, u.AvatarAt.Unix())
		avatar = &a
	}
	return userOut{u.ID, u.Username, u.Email, u.EmailVerified, u.DisplayName, u.GivenName, u.FamilyName, u.Status,
		u.Attributes, ts(u.LastLoginAt), avatar, u.Version, u.CreatedAt, u.UpdatedAt}
}

type groupOut struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Parent      string    `json:"parent,omitempty"`
	Version     int       `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
}

func toGroup(g core.Group, parents map[string]string) groupOut {
	o := groupOut{ID: g.ID, Slug: g.Slug, Name: g.Name, Description: g.Description, Version: g.Version, CreatedAt: g.CreatedAt}
	if g.ParentID != nil {
		o.Parent = parents[*g.ParentID]
	}
	return o
}

type roleOut struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Actions     []string `json:"actions"`
	Default     bool     `json:"default"`
}

type appOut struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Icon        string    `json:"icon"`
	LaunchURL   string    `json:"launch_url"`
	Description string    `json:"description"`
	Category    string    `json:"category"`
	AccountKey  string    `json:"account_key"`
	Enabled     bool      `json:"enabled"`
	Hosts       []string  `json:"hosts,omitempty"`
	Roles       []roleOut `json:"roles,omitempty"`
	Version     int       `json:"version"`
	CreatedAt   time.Time `json:"created_at"`
}

func toApp(a core.App) appOut {
	return appOut{ID: a.ID, Slug: a.Slug, Name: a.Name, Icon: a.Icon, LaunchURL: a.LaunchURL, Description: a.Description,
		Category: a.Category, AccountKey: a.AccountKey, Enabled: a.Enabled, Version: a.Version, CreatedAt: a.CreatedAt}
}

type zoneOut struct {
	ID      string   `json:"id"`
	Slug    string   `json:"slug"`
	Name    string   `json:"name"`
	CIDRs   []string `json:"cidrs"`
	Version int      `json:"version"`
}

func toZone(z core.Zone) zoneOut { return zoneOut{z.ID, z.Slug, z.Name, z.CIDRs, z.Version} }

type grantOut struct {
	ID         string         `json:"id"`
	Principal  string         `json:"principal"`
	App        string         `json:"app"`
	Roles      []string       `json:"roles"`
	Effect     string         `json:"effect"`
	Conditions map[string]any `json:"conditions"`
	ExpiresAt  *string        `json:"expires_at"`
	CreatedBy  string         `json:"created_by"`
	CreatedAt  time.Time      `json:"created_at"`
}

func toGrant(g core.Grant) grantOut {
	return grantOut{g.ID, g.Principal, g.AppSlug, g.Roles, g.Effect, g.Conditions, ts(g.ExpiresAt), g.CreatedBy, g.CreatedAt}
}

type policyOut struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Kind        string           `json:"kind"`
	AttachedTo  string           `json:"attached_to"`
	Description string           `json:"description"`
	Statements  []map[string]any `json:"statements"`
	Version     int              `json:"version"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

func toPolicy(p core.Policy) policyOut {
	return policyOut{p.ID, p.Name, p.Kind, p.AttachedTo, p.Description, p.Statements, p.Version, p.UpdatedAt}
}

type saOut struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
}

func toSA(s core.ServiceAccount) saOut {
	return saOut{s.ID, s.Slug, s.Name, s.Description, s.Disabled, s.CreatedAt}
}

type keyOut struct {
	ID         string    `json:"id"`
	Owner      string    `json:"owner"`
	Name       string    `json:"name"`
	Prefix     string    `json:"prefix"`
	Scopes     []string  `json:"scopes"`
	ExpiresAt  *string   `json:"expires_at"`
	LastUsedAt *string   `json:"last_used_at"`
	Revoked    bool      `json:"revoked"`
	CreatedAt  time.Time `json:"created_at"`
	Token      string    `json:"token,omitempty"` // only in the create response
}

func toKey(k core.APIKey) keyOut {
	return keyOut{k.ID, k.Owner, k.Name, k.Prefix, k.Scopes, ts(k.ExpiresAt), ts(k.LastUsedAt), k.RevokedAt != nil, k.CreatedAt, ""}
}

type auditOut struct {
	Seq        int64          `json:"seq"`
	TS         time.Time      `json:"ts"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	IP         string         `json:"ip"`
	Data       map[string]any `json:"data"`
}

func toAudit(e store.AuditEvent) auditOut {
	return auditOut{e.Seq, e.TS, e.Actor, e.Action, e.TargetType, e.TargetID, e.IP, e.Data}
}
