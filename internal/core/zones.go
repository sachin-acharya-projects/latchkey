package core

import (
	"context"
	"net/netip"
	"slices"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Zone is the domain view of a network zone.
type Zone = store.NetworkZone

// ZoneInternet is the implicit zone of any address that matches no
// configured zone. It cannot be created or deleted.
const ZoneInternet = "internet"

// NewZone is the input for CreateZone.
type NewZone struct {
	Slug  string
	Name  string
	CIDRs []string
}

func checkCIDRs(c *checker, cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for i, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if a, aerr := netip.ParseAddr(s); aerr == nil { // a bare IP means a single host
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				c.add("cidrs["+itoa(i)+"]", "%q is not a CIDR like 192.168.1.0/24 or an IP address", s)
				continue
			}
		}
		out = append(out, p.Masked().String())
	}
	if len(cidrs) == 0 {
		c.add("cidrs", "at least one CIDR is required")
	}
	return out
}

// CreateZone stores a network zone.
func (s *Service) CreateZone(ctx context.Context, a Actor, in NewZone) (Zone, error) {
	var c checker
	checkSlug(&c, "slug", in.Slug)
	if in.Slug == ZoneInternet {
		c.add("slug", "%q is built in: it means every address outside the other zones", ZoneInternet)
	}
	if in.Name == "" {
		c.add("name", "is required")
	}
	cidrs := checkCIDRs(&c, in.CIDRs)
	if err := c.err(); err != nil {
		return Zone{}, err
	}
	z := Zone{RealmID: s.realm, Slug: in.Slug, Name: in.Name, CIDRs: cidrs}
	err := s.do(ctx, a, change{action: "zone.created", targetType: "zone", targetID: func() string { return z.ID }, access: true,
		data: func() map[string]any { return map[string]any{"slug": z.Slug, "cidrs": cidrs} }},
		func(q *store.Queries) error { return q.CreateZone(ctx, &z) })
	return z, conflictField(err, conflict{"slug", "slug", "is already used by another zone"})
}

// SetZoneCIDRs replaces a zone's address ranges.
func (s *Service) SetZoneCIDRs(ctx context.Context, a Actor, slug string, version int, cidrs []string) (Zone, error) {
	var c checker
	norm := checkCIDRs(&c, cidrs)
	if err := c.err(); err != nil {
		return Zone{}, err
	}
	var z Zone
	err := s.do(ctx, a, change{action: "zone.updated", targetType: "zone", targetID: func() string { return z.ID }, access: true,
		data: func() map[string]any { return map[string]any{"slug": slug, "cidrs": norm} }},
		func(q *store.Queries) error {
			zs, err := q.ListZones(ctx, s.realm)
			if err != nil {
				return err
			}
			i := slices.IndexFunc(zs, func(z Zone) bool { return z.Slug == slug })
			if i < 0 {
				return store.ErrNotFound
			}
			z = zs[i]
			if z.Version != version {
				return store.ErrStale
			}
			z.CIDRs = norm
			return q.UpdateZone(ctx, &z)
		})
	return z, err
}

// ListZones lists configured zones.
func (s *Service) ListZones(ctx context.Context) ([]Zone, error) {
	return s.st.Q().ListZones(ctx, s.realm)
}

// ZoneResolver maps client addresses to zone slugs.
type ZoneResolver struct {
	zones []resolvedZone
}

type resolvedZone struct {
	slug     string
	prefixes []netip.Prefix
}

// NewZoneResolver builds a resolver from stored zones.
func NewZoneResolver(zs []Zone) *ZoneResolver {
	r := &ZoneResolver{}
	for _, z := range zs {
		rz := resolvedZone{slug: z.Slug}
		for _, c := range z.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				rz.prefixes = append(rz.prefixes, p)
			}
		}
		r.zones = append(r.zones, rz)
	}
	return r
}

// Resolve returns every zone containing ip, or ["internet"] if none does.
// An invalid address resolves to no zones (zone conditions then fail closed).
func (r *ZoneResolver) Resolve(ip netip.Addr) []string {
	if !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	var out []string
	for _, z := range r.zones {
		for _, p := range z.prefixes {
			if p.Contains(ip) {
				out = append(out, z.slug)
				break
			}
		}
	}
	if len(out) == 0 {
		return []string{ZoneInternet}
	}
	return out
}

// Slugs lists the configured zone slugs.
func (r *ZoneResolver) Slugs() []string {
	out := make([]string, 0, len(r.zones))
	for _, z := range r.zones {
		out = append(out, z.slug)
	}
	return out
}
