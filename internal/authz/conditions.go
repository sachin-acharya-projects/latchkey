package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// condResult is the outcome of one condition.
type condResult struct {
	holds   bool
	unknown bool   // a needed fact was missing from the context
	why     string // human explanation, used by the explainer
}

type compiledCondition struct {
	key  string
	eval func(ctx *Context) condResult
}

// operator form: either a bare scalar/list (equality / membership) or a map
// with exactly one operator key.
type op struct {
	name string // eq, ne, in, not_in, lt, lte, gt, gte
	val  any
}

func parseOp(v any) (op, error) {
	m, ok := v.(map[string]any)
	if !ok {
		if l, isList := v.([]any); isList {
			return op{"in", l}, nil
		}
		return op{"eq", v}, nil
	}
	if len(m) != 1 {
		return op{}, errors.New("operator map must have exactly one key")
	}
	for k, val := range m {
		switch k {
		case "eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte":
			return op{k, val}, nil
		default:
			return op{}, fmt.Errorf("unknown operator %q", k)
		}
	}
	panic("unreachable")
}

func stringList(v any) ([]string, error) {
	switch t := v.(type) {
	case string:
		return []string{t}, nil
	case []string:
		return t, nil
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("expected string, got %T", x)
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, fmt.Errorf("expected string or list of strings, got %T", v)
}

func toFloat(v any) (float64, error) {
	switch t := v.(type) {
	case int:
		return float64(t), nil
	case int64:
		return float64(t), nil
	case uint64:
		return float64(t), nil
	case float64:
		return t, nil
	}
	return 0, fmt.Errorf("expected number, got %T", v)
}

// setCondition compares a set-valued fact (zones, amr) with string operands.
func setCondition(key string, raw any, fact func(*Context) ([]string, bool)) (compiledCondition, error) {
	o, err := parseOp(raw)
	if err != nil {
		return compiledCondition{}, err
	}
	want, err := stringList(o.val)
	if err != nil {
		return compiledCondition{}, err
	}
	var match func(have []string) bool
	switch o.name {
	case "eq", "in":
		match = func(have []string) bool { return intersects(have, want) }
	case "ne", "not_in":
		match = func(have []string) bool { return !intersects(have, want) }
	default:
		return compiledCondition{}, fmt.Errorf("operator %q not supported for %s", o.name, key)
	}
	return compiledCondition{key, func(c *Context) condResult {
		have, ok := fact(c)
		if !ok {
			return condResult{unknown: true, why: key + " is unknown"}
		}
		h := match(have)
		return condResult{holds: h, why: fmt.Sprintf("%s=%s %s [%s]", key, fmtSet(have), opWord(o.name, h), strings.Join(want, ","))}
	}}, nil
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func fmtSet(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ",")
}

func opWord(name string, holds bool) string {
	in := name == "eq" || name == "in"
	if in == holds {
		return "in"
	}
	return "not in"
}

var acrLevels = map[string]int{"bronze": 1, "silver": 2, "gold": 3}

func compileCondition(key string, raw any) (compiledCondition, error) {
	switch key {
	case "network.zone":
		return setCondition(key, raw, func(c *Context) ([]string, bool) {
			if c.Zones == nil && !c.IP.IsValid() {
				return nil, false
			}
			return c.Zones, true
		})
	case "auth.method":
		return setCondition(key, raw, func(c *Context) ([]string, bool) {
			return c.AMR, c.Authenticated
		})
	case "protocol":
		return setCondition(key, raw, func(c *Context) ([]string, bool) {
			return []string{c.Protocol}, c.Protocol != ""
		})
	case "network.cidr":
		o, err := parseOp(raw)
		if err != nil {
			return compiledCondition{}, err
		}
		if o.name != "in" && o.name != "not_in" && o.name != "eq" {
			return compiledCondition{}, fmt.Errorf("operator %q not supported for %s", o.name, key)
		}
		cidrs, err := stringList(o.val)
		if err != nil {
			return compiledCondition{}, err
		}
		prefixes := make([]netip.Prefix, 0, len(cidrs))
		for _, s := range cidrs {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return compiledCondition{}, err
			}
			prefixes = append(prefixes, p.Masked())
		}
		negate := o.name == "not_in"
		return compiledCondition{key, func(c *Context) condResult {
			if !c.IP.IsValid() {
				return condResult{unknown: true, why: "client IP is unknown"}
			}
			in := false
			for _, p := range prefixes {
				if p.Contains(c.IP.Unmap()) {
					in = true
					break
				}
			}
			word := "in"
			if !in {
				word = "not in"
			}
			return condResult{holds: in != negate, why: fmt.Sprintf("ip %s %s [%s]", c.IP, word, strings.Join(cidrs, ","))}
		}}, nil
	case "auth.mfa", "device.registered":
		o, err := parseOp(raw)
		if err != nil {
			return compiledCondition{}, err
		}
		want, ok := o.val.(bool)
		if !ok || (o.name != "eq" && o.name != "ne") {
			return compiledCondition{}, errors.New("expected true/false or {ne: bool}")
		}
		rule := fmt.Sprintf("%s %t", o.name, want)
		if o.name == "ne" {
			want = !want
		}
		return compiledCondition{key, func(c *Context) condResult {
			var have bool
			if key == "auth.mfa" {
				if !c.Authenticated {
					return condResult{unknown: true, why: "no interactive sign-in"}
				}
				have = c.MFA()
			} else {
				if c.DeviceRegistered == nil {
					return condResult{unknown: true, why: "device is unknown"}
				}
				have = *c.DeviceRegistered
			}
			return condResult{holds: have == want, why: fmt.Sprintf("%s is %t (rule: %s)", key, have, rule)}
		}}, nil
	case "auth.age":
		o, err := parseOp(raw)
		if err != nil {
			return compiledCondition{}, err
		}
		limit, err := toFloat(o.val)
		if err != nil {
			return compiledCondition{}, err
		}
		cmp, err := numCmp(o.name)
		if err != nil {
			return compiledCondition{}, err
		}
		return compiledCondition{key, func(c *Context) condResult {
			if !c.Authenticated || c.AuthTime.IsZero() {
				return condResult{unknown: true, why: "sign-in time is unknown"}
			}
			age := c.Now.Sub(c.AuthTime).Seconds()
			return condResult{holds: cmp(age, limit), why: fmt.Sprintf("signed in %ds ago (%s %v)", int(age), o.name, limit)}
		}}, nil
	case "auth.acr":
		o, err := parseOp(raw)
		if err != nil {
			return compiledCondition{}, err
		}
		s, ok := o.val.(string)
		lvl, known := acrLevels[s]
		if !ok || !known {
			return compiledCondition{}, errors.New("expected bronze, silver or gold")
		}
		cmp, err := numCmp(o.name)
		if err != nil {
			return compiledCondition{}, err
		}
		return compiledCondition{key, func(c *Context) condResult {
			have, ok := acrLevels[c.ACR]
			if !c.Authenticated || !ok {
				return condResult{unknown: true, why: "sign-in strength is unknown"}
			}
			return condResult{holds: cmp(float64(have), float64(lvl)), why: fmt.Sprintf("acr=%s (%s %s)", c.ACR, o.name, s)}
		}}, nil
	case "time.before", "time.after":
		s, ok := raw.(string)
		if !ok {
			if t, isTime := raw.(time.Time); isTime {
				s, ok = t.Format(time.RFC3339), true
			}
		}
		if !ok {
			return compiledCondition{}, errors.New("expected RFC 3339 timestamp")
		}
		at, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return compiledCondition{}, err
		}
		before := key == "time.before"
		return compiledCondition{key, func(c *Context) condResult {
			h := c.Now.Before(at)
			if !before {
				h = c.Now.After(at)
			}
			return condResult{holds: h, why: fmt.Sprintf("now %s %s", strings.TrimPrefix(key, "time."), at.Format(time.RFC3339))}
		}}, nil
	case "time.window":
		return compileTimeWindow(raw)
	}
	return compiledCondition{}, fmt.Errorf("unknown condition")
}

func numCmp(name string) (func(a, b float64) bool, error) {
	switch name {
	case "eq":
		return func(a, b float64) bool { return a == b }, nil
	case "ne":
		return func(a, b float64) bool { return a != b }, nil
	case "lt":
		return func(a, b float64) bool { return a < b }, nil
	case "lte":
		return func(a, b float64) bool { return a <= b }, nil
	case "gt":
		return func(a, b float64) bool { return a > b }, nil
	case "gte":
		return func(a, b float64) bool { return a >= b }, nil
	}
	return nil, fmt.Errorf("operator %q not supported for numbers", name)
}

var weekdays = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// time.window: {days: [mon, tue, ...] or ["mon-fri"], from: "08:00", to: "22:00", tz: "Asia/Kathmandu"}
// A window whose "to" is earlier than "from" wraps past midnight.
func compileTimeWindow(raw any) (compiledCondition, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return compiledCondition{}, errors.New("expected {days, from, to, tz}")
	}
	loc := time.UTC
	if tz, ok := m["tz"].(string); ok && tz != "" {
		l, err := time.LoadLocation(tz)
		if err != nil {
			return compiledCondition{}, err
		}
		loc = l
	}
	var days [7]bool
	if rawDays, ok := m["days"]; ok {
		list, err := stringList(rawDays)
		if err != nil {
			return compiledCondition{}, err
		}
		for _, d := range list {
			d = strings.ToLower(d)
			if a, b, isRange := strings.Cut(d, "-"); isRange {
				from, ok1 := weekdays[a]
				to, ok2 := weekdays[b]
				if !ok1 || !ok2 {
					return compiledCondition{}, fmt.Errorf("bad day range %q", d)
				}
				for w := from; ; w = (w + 1) % 7 {
					days[w] = true
					if w == to {
						break
					}
				}
				continue
			}
			w, ok := weekdays[d]
			if !ok {
				return compiledCondition{}, fmt.Errorf("bad day %q", d)
			}
			days[w] = true
		}
	} else {
		days = [7]bool{true, true, true, true, true, true, true}
	}
	parseHM := func(k, def string) (int, error) {
		s, _ := m[k].(string)
		if s == "" {
			s = def
		}
		t, err := time.Parse("15:04", s)
		if err != nil {
			return 0, fmt.Errorf("%s: expected HH:MM", k)
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	from, err := parseHM("from", "00:00")
	if err != nil {
		return compiledCondition{}, err
	}
	to, err := parseHM("to", "24:00")
	if err != nil {
		to = 24 * 60
		if s, _ := m["to"].(string); s != "" && s != "24:00" {
			return compiledCondition{}, err
		}
	}
	return compiledCondition{"time.window", func(c *Context) condResult {
		now := c.Now.In(loc)
		mins := now.Hour()*60 + now.Minute()
		day := now.Weekday()
		var in bool
		if from <= to {
			in = days[day] && mins >= from && mins < to
		} else { // wraps midnight: the part after midnight belongs to the previous day's window
			in = (days[day] && mins >= from) || (days[(day+6)%7] && mins < to)
		}
		return condResult{holds: in, why: fmt.Sprintf("local time %s %s", now.Format("Mon 15:04"), map[bool]string{true: "inside window", false: "outside window"}[in])}
	}}, nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
