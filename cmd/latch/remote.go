package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// out is where commands print (tests replace it).
var out io.Writer = os.Stdout

// jsonOutput is set by a --json flag anywhere on the command line.
var jsonOutput bool

func stripGlobalFlags(args []string) []string {
	var rest []string
	for _, a := range args {
		if a == "--json" || a == "-json" {
			jsonOutput = true
			continue
		}
		rest = append(rest, a)
	}
	return rest
}

func printJSON(v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table prints rows from objects; cols are "Header=field" (field may be a
// dotted path or a func).
type col struct {
	head string
	get  func(map[string]any) string
}

func f(head, field string) col {
	return col{head, func(m map[string]any) string { return str(m[field]) }}
}

func str(v any) string {
	switch t := v.(type) {
	case nil:
		return "-"
	case string:
		if t == "" {
			return "-"
		}
		return t
	case bool:
		if t {
			return "yes"
		}
		return "no"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = str(x)
		}
		if len(parts) == 0 {
			return "-"
		}
		return strings.Join(parts, ",")
	case map[string]any:
		if len(t) == 0 {
			return "-"
		}
		b, _ := json.Marshal(t)
		return string(b)
	}
	return fmt.Sprint(v)
}

func short(id any) string {
	s := str(id)
	if len(s) > 13 {
		return s[len(s)-12:]
	}
	return s
}

func printTable(rows []map[string]any, cols ...col) error {
	if jsonOutput {
		return printJSON(rows)
	}
	if len(rows) == 0 {
		_, err := fmt.Fprintln(out, "(none)")
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	heads := make([]string, len(cols))
	for i, c := range cols {
		heads[i] = c.head
	}
	_, _ = fmt.Fprintln(tw, strings.Join(heads, "\t"))
	for _, r := range rows {
		vals := make([]string, len(cols))
		for i, c := range cols {
			vals[i] = c.get(r)
		}
		_, _ = fmt.Fprintln(tw, strings.Join(vals, "\t"))
	}
	return tw.Flush()
}

func printObject(m map[string]any, keys ...string) error {
	if jsonOutput {
		return printJSON(m)
	}
	tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	for _, k := range keys {
		_, _ = fmt.Fprintf(tw, "%s:\t%s\n", k, str(m[k]))
	}
	return tw.Flush()
}

func done(format string, a ...any) error {
	if jsonOutput {
		return printJSON(map[string]any{"ok": true, "message": fmt.Sprintf(format, a...)})
	}
	_, err := fmt.Fprintf(out, format+"\n", a...)
	return err
}

// parseTTL accepts Go durations plus "d" (days) and "w" (weeks).
func parseTTL(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	for suffix, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			if v, err := strconv.Atoi(n); err == nil && v > 0 {
				return time.Duration(v) * unit, nil
			}
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q (examples: 12h, 7d, 2w)", s)
	}
	return d, nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, splitList(v)...); return nil }

func splitList(v string) []string {
	var outv []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			outv = append(outv, p)
		}
	}
	return outv
}

// parseFlags parses flags that may appear after positional arguments.
func parseFlags(fs *flag.FlagSet, args []string, positional int) ([]string, error) {
	var pos, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			rest = append(rest, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") {
				if fl := fs.Lookup(name); fl != nil {
					if bf, ok := fl.Value.(interface{ IsBoolFlag() bool }); !ok || !bf.IsBoolFlag() {
						if i+1 < len(args) {
							i++
							rest = append(rest, args[i])
						}
					}
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(rest); err != nil {
		return nil, err
	}
	if len(pos) < positional {
		fs.Usage()
		return nil, fmt.Errorf("missing argument(s)")
	}
	return pos, nil
}

func usageFor(fs *flag.FlagSet, line string) {
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: latch %s\n", line)
		fs.PrintDefaults()
	}
}

func confirm(prompt string, yes bool) bool {
	if yes {
		return true
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "y")
}

type page struct {
	Data       []map[string]any `json:"data"`
	NextCursor string           `json:"next_cursor"`
}

// ---------------------------------------------------------------- login

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	server := fs.String("server", "", "server URL, e.g. https://auth.example.com (required)")
	tokenFile := fs.String("token-file", "", "read the API key from this file instead of a prompt")
	usageFor(fs, "login -server URL [-token-file FILE]")
	if _, err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	if *server == "" {
		fs.Usage()
		return errors.New("-server is required")
	}
	var token string
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile) //nolint:gosec // user-chosen file
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	} else {
		fmt.Fprint(os.Stderr, "API key (lkk_…): ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		token = strings.TrimSpace(line)
	}
	c := &apiClient{cfg: cliConfig{Server: strings.TrimRight(*server, "/"), Token: token}, http: newClientHTTP()}
	var me map[string]any
	if err := c.do("GET", "/me", nil, nil, &me); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	p, err := saveCLIConfig(c.cfg)
	if err != nil {
		return err
	}
	return done("Logged in to %s as %s (saved to %s)", c.cfg.Server, str(me["principal"]), p)
}

func cmdWhoami([]string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	var me map[string]any
	if err := c.do("GET", "/me", nil, nil, &me); err != nil {
		return err
	}
	me["server"] = c.cfg.Server
	return printObject(me, "server", "principal", "scopes", "ip")
}

// ---------------------------------------------------------------- users

func cmdUsers(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("users list", flag.ContinueOnError)
		q := fs.String("q", "", "search username, name or email")
		status := fs.String("status", "", "active | disabled | locked | invited")
		usageFor(fs, "users list [-q TEXT] [-status S]")
		if _, err := parseFlags(fs, args, 0); err != nil {
			return err
		}
		var all []map[string]any
		cursor := ""
		for {
			var p page
			v := url.Values{"limit": {"500"}, "q": {*q}, "status": {*status}, "cursor": {cursor}}
			if err := c.do("GET", "/users", v, nil, &p); err != nil {
				return err
			}
			all = append(all, p.Data...)
			if p.NextCursor == "" {
				break
			}
			cursor = p.NextCursor
		}
		return printTable(all, f("USERNAME", "username"), f("NAME", "display_name"), f("EMAIL", "email"), f("STATUS", "status"),
			f("LAST LOGIN", "last_login_at"), f("ID", "id"))
	case "get", "show":
		return withUser(c, args, func(id string) error {
			var u map[string]any
			if err := c.do("GET", "/users/"+id, nil, nil, &u); err != nil {
				return err
			}
			var g map[string]any
			_ = c.do("GET", "/users/"+id+"/groups", nil, nil, &g)
			u["groups"] = g["effective_groups"]
			return printObject(u, "id", "username", "display_name", "email", "status", "groups", "attributes", "last_login_at", "created_at", "version")
		})
	case "add", "create":
		fs := flag.NewFlagSet("users add", flag.ContinueOnError)
		email := fs.String("email", "", "email address")
		name := fs.String("name", "", "display name (default: first + last name)")
		first := fs.String("first", "", "first (given) name")
		last := fs.String("last", "", "last (family) name")
		var groups multi
		fs.Var(&groups, "group", "add to group (repeatable or comma-separated)")
		usageFor(fs, "users add USERNAME [-email E] [-name N] [-group G]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		var u map[string]any
		if *name == "" {
			*name = strings.TrimSpace(*first + " " + *last)
		}
		if err := c.do("POST", "/users", nil, map[string]any{"username": pos[0], "email": *email, "display_name": *name,
			"given_name": *first, "family_name": *last}, &u); err != nil {
			return err
		}
		for _, g := range groups {
			if err := c.do("PUT", "/groups/"+g+"/members/"+str(u["id"]), nil, nil, nil); err != nil {
				return fmt.Errorf("user created, but adding to group %s failed: %w", g, err)
			}
		}
		return done("Created user %s (%s)%s", pos[0], u["id"], inGroups(groups))
	case "set", "update":
		fs := flag.NewFlagSet("users set", flag.ContinueOnError)
		email := fs.String("email", "\x00", "new email ('' clears it)")
		name := fs.String("name", "\x00", "new display name")
		username := fs.String("username", "\x00", "new username")
		usageFor(fs, "users set USER [-email E] [-name N] [-username U]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		return withUser(c, pos, func(id string) error {
			var cur map[string]any
			if err := c.do("GET", "/users/"+id, nil, nil, &cur); err != nil {
				return err
			}
			patch := map[string]any{"version": cur["version"]}
			for k, v := range map[string]*string{"email": email, "display_name": name, "username": username} {
				if *v != "\x00" {
					patch[k] = *v
				}
			}
			if len(patch) == 1 {
				return errors.New("nothing to change (use -email, -name or -username)")
			}
			if err := c.do("PATCH", "/users/"+id, nil, patch, nil); err != nil {
				return err
			}
			return done("Updated user %s", pos[0])
		})
	case "set-password", "passwd":
		fs := flag.NewFlagSet("users set-password", flag.ContinueOnError)
		file := fs.String("password-file", "", "read the password from this file instead of a prompt")
		usageFor(fs, "users set-password USER [-password-file FILE]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		pw, err := readSecret(*file, "New password for "+pos[0]+": ")
		if err != nil {
			return err
		}
		return withUser(c, pos, func(id string) error {
			if err := c.do("PUT", "/users/"+id+"/password", nil, map[string]any{"password": pw}, nil); err != nil {
				return err
			}
			return done("Password set for %s (their other sessions were signed out)", pos[0])
		})
	case "avatar", "photo":
		fs := flag.NewFlagSet("users avatar", flag.ContinueOnError)
		file := fs.String("f", "", "PNG, JPEG or WebP to use as the profile picture")
		remove := fs.Bool("remove", false, "remove the profile picture")
		usageFor(fs, "users avatar USER -f photo.jpg | -remove")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		return withUser(c, pos, func(id string) error {
			if *remove {
				if err := c.do("DELETE", "/users/"+id+"/avatar", nil, nil, nil); err != nil {
					return err
				}
				return done("Removed the profile picture of %s", pos[0])
			}
			if *file == "" {
				return errors.New("use -f FILE or -remove")
			}
			data, err := os.ReadFile(*file) //nolint:gosec // user-chosen file
			if err != nil {
				return err
			}
			if err := c.raw("PUT", "/users/"+id+"/avatar", "application/octet-stream", data); err != nil {
				return err
			}
			return done("Set the profile picture of %s", pos[0])
		})
	case "credentials", "creds":
		return withUser(c, args, func(id string) error {
			var p page
			if err := c.do("GET", "/users/"+id+"/credentials", nil, nil, &p); err != nil {
				return err
			}
			return printTable(p.Data, f("TYPE", "type"), f("LABEL", "label"), f("LAST USED", "last_used_at"), f("ADDED", "created_at"), f("ID", "id"))
		})
	case "remove-credential":
		fs := flag.NewFlagSet("users remove-credential", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		usageFor(fs, "users remove-credential USER CRED_ID|recovery [-yes]")
		pos, err := parseFlags(fs, args, 2)
		if err != nil {
			return err
		}
		return withUser(c, pos, func(id string) error {
			if !confirm(fmt.Sprintf("Remove sign-in method %s from %s?", pos[1], pos[0]), *yes) {
				return errors.New("cancelled")
			}
			if err := c.do("DELETE", "/users/"+id+"/credentials/"+pos[1], nil, nil, nil); err != nil {
				return err
			}
			return done("Removed %s from %s", pos[1], pos[0])
		})
	case "disable", "lock", "enable":
		fs := flag.NewFlagSet("users "+sub, flag.ContinueOnError)
		reason := fs.String("reason", "", "why (recorded in the audit log)")
		usageFor(fs, "users "+sub+" USER [-reason TEXT]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		status := map[string]string{"disable": "disabled", "lock": "locked", "enable": "active"}[sub]
		return withUser(c, pos, func(id string) error {
			if err := c.do("PUT", "/users/"+id+"/status", nil, map[string]any{"status": status, "reason": *reason}, nil); err != nil {
				return err
			}
			return done("User %s is now %s", pos[0], status)
		})
	case "delete", "rm":
		fs := flag.NewFlagSet("users delete", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		usageFor(fs, "users delete USER [-yes]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		return withUser(c, pos, func(id string) error {
			if !confirm(fmt.Sprintf("Delete user %s, their grants and API keys?", pos[0]), *yes) {
				return errors.New("cancelled")
			}
			if err := c.do("DELETE", "/users/"+id, nil, nil, nil); err != nil {
				return err
			}
			return done("Deleted user %s", pos[0])
		})
	}
	return unknownSub("users", sub, "list, get, add, set, set-password, disable, lock, enable, delete")
}

func inGroups(g []string) string {
	if len(g) == 0 {
		return ""
	}
	return " in " + strings.Join(g, ", ")
}

func withUser(c *apiClient, args []string, fn func(id string) error) error {
	if len(args) == 0 {
		return errors.New("missing USER (username or id)")
	}
	id, err := c.resolveUser(args[0])
	if err != nil {
		return err
	}
	return fn(id)
}

func subcommand(args []string, def string) (string, []string) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return def, args
	}
	return args[0], args[1:]
}

// cliSubcommands lists every subcommand per command group. It drives the
// "unknown command" help and the API/CLI parity test (openapi x-cli).
var cliSubcommands = map[string][]string{
	"users":    {"list", "get", "add", "set", "set-password", "avatar", "credentials", "remove-credential", "disable", "lock", "enable", "delete"},
	"groups":   {"list", "members", "add", "set", "delete", "add-member", "remove-member"},
	"apps":     {"list", "get", "add", "hosts", "role", "rules", "oidc", "delete"},
	"zones":    {"list", "add", "set"},
	"grants":   {"list", "delete"},
	"policies": {"list", "get", "apply", "delete"},
	"keys":     {"list", "create", "revoke"},
	"sa":       {"list", "add", "disable", "enable", "delete"},
	"access":   {"matrix"},
}

func unknownSub(group, sub, _ string) error {
	return fmt.Errorf("unknown command %q for %s (valid: %s)", sub, group, strings.Join(cliSubcommands[group], ", "))
}

// ---------------------------------------------------------------- groups

func cmdGroups(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		var p page
		if err := c.do("GET", "/groups", nil, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("SLUG", "slug"), f("NAME", "name"), f("PARENT", "parent"), f("DESCRIPTION", "description"))
	case "members":
		if len(args) < 1 {
			return errors.New("usage: latch groups members SLUG")
		}
		var p page
		if err := c.do("GET", "/groups/"+args[0]+"/members", nil, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("USERNAME", "username"), f("NAME", "display_name"), f("STATUS", "status"), f("UNTIL", "expires_at"))
	case "add", "create":
		fs := flag.NewFlagSet("groups add", flag.ContinueOnError)
		name := fs.String("name", "", "display name (default: the slug)")
		desc := fs.String("description", "", "description")
		parent := fs.String("parent", "", "parent group slug (one level of nesting)")
		usageFor(fs, "groups add SLUG [-name N] [-parent P]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		if *name == "" {
			*name = pos[0]
		}
		if err := c.do("POST", "/groups", nil, map[string]any{"slug": pos[0], "name": *name, "description": *desc, "parent": *parent}, nil); err != nil {
			return err
		}
		return done("Created group %s", pos[0])
	case "set", "update":
		fs := flag.NewFlagSet("groups set", flag.ContinueOnError)
		name := fs.String("name", "\x00", "new display name")
		desc := fs.String("description", "\x00", "new description")
		parent := fs.String("parent", "\x00", "new parent group slug ('' removes the parent)")
		usageFor(fs, "groups set SLUG [-name N] [-description D] [-parent P]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		var p page
		if err := c.do("GET", "/groups", nil, nil, &p); err != nil {
			return err
		}
		i := slices.IndexFunc(p.Data, func(g map[string]any) bool { return g["slug"] == pos[0] })
		if i < 0 {
			return fmt.Errorf("no group %q", pos[0])
		}
		patch := map[string]any{"version": p.Data[i]["version"]}
		for k, v := range map[string]*string{"name": name, "description": desc, "parent": parent} {
			if *v != "\x00" {
				patch[k] = *v
			}
		}
		if len(patch) == 1 {
			return errors.New("nothing to change (use -name, -description or -parent)")
		}
		if err := c.do("PATCH", "/groups/"+pos[0], nil, patch, nil); err != nil {
			return err
		}
		return done("Updated group %s", pos[0])
	case "delete", "rm":
		fs := flag.NewFlagSet("groups delete", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		usageFor(fs, "groups delete SLUG [-yes]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		if !confirm(fmt.Sprintf("Delete group %s and every grant given to it?", pos[0]), *yes) {
			return errors.New("cancelled")
		}
		if err := c.do("DELETE", "/groups/"+pos[0], nil, nil, nil); err != nil {
			return err
		}
		return done("Deleted group %s", pos[0])
	case "add-member", "join":
		fs := flag.NewFlagSet("groups add-member", flag.ContinueOnError)
		ttl := fs.String("for", "", "membership expires after this long (e.g. 7d)")
		usageFor(fs, "groups add-member GROUP USER... [-for 7d]")
		pos, err := parseFlags(fs, args, 2)
		if err != nil {
			return err
		}
		d, err := parseTTL(*ttl)
		if err != nil {
			return err
		}
		var body any
		if d > 0 {
			body = map[string]any{"expires_at": time.Now().Add(d).UTC().Format(time.RFC3339)}
		}
		for _, u := range pos[1:] {
			id, err := c.resolveUser(u)
			if err != nil {
				return err
			}
			if err := c.do("PUT", "/groups/"+pos[0]+"/members/"+id, nil, body, nil); err != nil {
				return err
			}
		}
		return done("Added %s to %s", strings.Join(pos[1:], ", "), pos[0])
	case "remove-member", "leave":
		usage := "groups remove-member GROUP USER..."
		if len(args) < 2 {
			return errors.New("usage: latch " + usage)
		}
		for _, u := range args[1:] {
			id, err := c.resolveUser(u)
			if err != nil {
				return err
			}
			if err := c.do("DELETE", "/groups/"+args[0]+"/members/"+id, nil, nil, nil); err != nil {
				return err
			}
		}
		return done("Removed %s from %s", strings.Join(args[1:], ", "), args[0])
	}
	return unknownSub("groups", sub, "list, add, delete, add-member, remove-member")
}

// ---------------------------------------------------------------- apps

func cmdApps(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		var p page
		if err := c.do("GET", "/apps", nil, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("SLUG", "slug"), f("NAME", "name"), f("CATEGORY", "category"), f("ACCOUNT KEY", "account_key"), f("ENABLED", "enabled"))
	case "get", "show":
		if len(args) < 1 {
			return errors.New("usage: latch apps get SLUG")
		}
		var a map[string]any
		if err := c.do("GET", "/apps/"+args[0], nil, nil, &a); err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(a)
		}
		if err := printObject(a, "slug", "name", "hosts", "launch_url", "category", "account_key", "enabled"); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, "\nRoles:")
		roles, _ := a["roles"].([]any)
		rows := make([]map[string]any, 0, len(roles))
		for _, r := range roles {
			rows = append(rows, r.(map[string]any))
		}
		return printTable(rows, f("ROLE", "slug"), f("NAME", "name"), f("ACTIONS", "actions"), f("DEFAULT", "default"))
	case "add", "create":
		fs := flag.NewFlagSet("apps add", flag.ContinueOnError)
		name := fs.String("name", "", "display name (default: the slug)")
		launch := fs.String("url", "", "launch URL")
		category := fs.String("category", "", "category, e.g. Media")
		accountKey := fs.String("account-key", "", "how the app identifies accounts: username | stable_id | email")
		var hosts, roles multi
		fs.Var(&hosts, "host", "host name the app answers to (repeatable)")
		fs.Var(&roles, "role", "role as NAME=action1+action2 (repeatable); default: one role 'user'")
		usageFor(fs, "apps add SLUG [-name N] -host H [-role viewer=jellyfin:stream] [-url U]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		slug := pos[0]
		if *name == "" {
			*name = slug
		}
		var roleSpecs []map[string]any
		for _, r := range roles {
			n, acts, _ := strings.Cut(r, "=")
			var actions []string
			for _, a := range strings.Split(acts, "+") {
				if a = strings.TrimSpace(a); a != "" {
					if !strings.Contains(a, ":") {
						a = slug + ":" + a
					}
					actions = append(actions, a)
				}
			}
			roleSpecs = append(roleSpecs, map[string]any{"slug": n, "name": n, "actions": actions})
		}
		body := map[string]any{"slug": slug, "name": *name, "hosts": hosts, "launch_url": *launch, "category": *category,
			"account_key": *accountKey, "roles": roleSpecs}
		if err := c.do("POST", "/apps", nil, body, nil); err != nil {
			return err
		}
		return done("Created app %s", slug)
	case "hosts":
		if len(args) < 2 {
			return errors.New("usage: latch apps hosts SLUG HOST [HOST]")
		}
		if err := c.do("PUT", "/apps/"+args[0]+"/hosts", nil, map[string]any{"hosts": args[1:]}, nil); err != nil {
			return err
		}
		return done("App %s now answers to %s", args[0], strings.Join(args[1:], ", "))
	case "rules":
		fs := flag.NewFlagSet("apps rules", flag.ContinueOnError)
		file := fs.String("f", "", "set rules from a YAML/JSON file ({rules: [...], native_auth: {...}})")
		clearAll := fs.Bool("clear", false, "remove every rule (all requests use browser sign-in)")
		usageFor(fs, "apps rules SLUG [-f FILE | -clear]   (no flag: show)")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		path := "/apps/" + pos[0] + "/route-rules"
		switch {
		case *clearAll:
			if err := c.do("PUT", path, nil, map[string]any{"rules": []any{}}, nil); err != nil {
				return err
			}
			return done("Removed all route rules of %s", pos[0])
		case *file != "":
			raw, err := os.ReadFile(*file) //nolint:gosec // user-chosen file
			if err != nil {
				return err
			}
			var doc map[string]any
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				return fmt.Errorf("%s: %w", *file, err)
			}
			if err := c.do("PUT", path, nil, doc, nil); err != nil {
				return err
			}
			n, _ := doc["rules"].([]any)
			return done("Set %d route rule(s) on %s", len(n), pos[0])
		}
		var rs map[string]any
		if err := c.do("GET", path, nil, nil, &rs); err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(rs)
		}
		rules, _ := rs["rules"].([]any)
		rows := make([]map[string]any, 0, len(rules))
		for _, x := range rules {
			rows = append(rows, x.(map[string]any))
		}
		if err := printTable(rows, f("RULE", "name"), f("PATHS", "paths"), f("METHODS", "methods"), f("HEADER", "require_header"),
			f("ZONES", "zones"), f("MODE", "mode"), f("VERIFIER", "verifier")); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, "Anything else: browser sign-in (session).")
		if n, ok := rs["native_auth"].(map[string]any); ok {
			_, _ = fmt.Fprintf(out, "App credentials are checked at %s (username field %q).\n", str(n["introspect_url"]), str(n["user_field"]))
		}
		return nil
	case "oidc":
		fs := flag.NewFlagSet("apps oidc", flag.ContinueOnError)
		var redirects, logouts multi
		fs.Var(&redirects, "redirect", "redirect URL the app receives sign-ins at (repeatable); sets up OIDC")
		fs.Var(&logouts, "logout", "URL to return to after sign-out (repeatable)")
		public := fs.Bool("public", false, "public client (SPA, mobile or CLI app): no secret, PKCE required")
		rotate := fs.Bool("rotate-secret", false, "issue a new client secret")
		remove := fs.Bool("delete", false, "remove the OIDC client and revoke its tokens")
		usageFor(fs, "apps oidc SLUG [-redirect URL]... [-logout URL] [-public] | -rotate-secret | -delete   (no flag: show)")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		path := "/apps/" + pos[0] + "/oidc"
		var o map[string]any
		switch {
		case *remove:
			if err := c.do("DELETE", path, nil, nil, nil); err != nil {
				return err
			}
			return done("Removed the OIDC client of %s", pos[0])
		case *rotate:
			if err := c.do("POST", path+"/secret", nil, nil, &o); err != nil {
				return err
			}
			if jsonOutput {
				return printJSON(o)
			}
			_, err := fmt.Fprintf(out, "New client secret for %s (shown once; update the app now):\n\n  %s\n", pos[0], o["client_secret"])
			return err
		case len(redirects) > 0:
			if err := c.do("PUT", path, nil, map[string]any{"redirect_uris": redirects, "post_logout_redirect_uris": logouts, "public": *public}, &o); err != nil {
				return err
			}
		default:
			if err := c.do("GET", path, nil, nil, &o); err != nil {
				return err
			}
		}
		if jsonOutput {
			return printJSON(o)
		}
		if err := printObject(o, "client_id", "client_secret", "public", "redirect_uris", "issuer", "discovery_url",
			"authorization_endpoint", "token_endpoint", "userinfo_endpoint", "scopes"); err != nil {
			return err
		}
		if o["client_secret"] != nil {
			_, _ = fmt.Fprintln(out, "\nThe client secret is shown once. Store it in the app's settings now.")
		}
		return nil
	case "role":
		fs := flag.NewFlagSet("apps role", flag.ContinueOnError)
		name := fs.String("name", "", "display name")
		usageFor(fs, "apps role SLUG ROLE ACTION... [-name N]")
		pos, err := parseFlags(fs, args, 3)
		if err != nil {
			return err
		}
		acts := pos[2:]
		for i, a := range acts {
			if !strings.Contains(a, ":") {
				acts[i] = pos[0] + ":" + a
			}
		}
		if err := c.do("PUT", "/apps/"+pos[0]+"/roles/"+pos[1], nil, map[string]any{"name": *name, "actions": acts}, nil); err != nil {
			return err
		}
		return done("Role %s of %s now allows %s", pos[1], pos[0], strings.Join(acts, ", "))
	case "delete", "rm":
		fs := flag.NewFlagSet("apps delete", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		usageFor(fs, "apps delete SLUG [-yes]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		if !confirm(fmt.Sprintf("Delete app %s with its hosts, roles and grants?", pos[0]), *yes) {
			return errors.New("cancelled")
		}
		if err := c.do("DELETE", "/apps/"+pos[0], nil, nil, nil); err != nil {
			return err
		}
		return done("Deleted app %s", pos[0])
	}
	return unknownSub("apps", sub, "list, get, add, hosts, role, delete")
}

// ---------------------------------------------------------------- zones

func cmdZones(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		var p page
		if err := c.do("GET", "/zones", nil, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("SLUG", "slug"), f("NAME", "name"), f("CIDRS", "cidrs"))
	case "add", "create":
		fs := flag.NewFlagSet("zones add", flag.ContinueOnError)
		name := fs.String("name", "", "display name (default: the slug)")
		usageFor(fs, "zones add SLUG CIDR... [-name N]")
		pos, err := parseFlags(fs, args, 2)
		if err != nil {
			return err
		}
		if *name == "" {
			*name = pos[0]
		}
		if err := c.do("POST", "/zones", nil, map[string]any{"slug": pos[0], "name": *name, "cidrs": pos[1:]}, nil); err != nil {
			return err
		}
		return done("Created zone %s (%s)", pos[0], strings.Join(pos[1:], ", "))
	case "set":
		if len(args) < 2 {
			return errors.New("usage: latch zones set SLUG CIDR [CIDR]")
		}
		var p page
		if err := c.do("GET", "/zones", nil, nil, &p); err != nil {
			return err
		}
		i := slices.IndexFunc(p.Data, func(z map[string]any) bool { return z["slug"] == args[0] })
		if i < 0 {
			return fmt.Errorf("no zone %q", args[0])
		}
		if err := c.do("PUT", "/zones/"+args[0]+"/cidrs", nil, map[string]any{"version": p.Data[i]["version"], "cidrs": args[1:]}, nil); err != nil {
			return err
		}
		return done("Zone %s is now %s", args[0], strings.Join(args[1:], ", "))
	}
	return unknownSub("zones", sub, "list, add, set")
}

// ---------------------------------------------------------------- grants

// cmdGrant is the everyday shortcut: latch grant WHO APP ROLE... [flags]
func cmdGrant(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	ttl := fs.String("for", "", "access expires after this long (e.g. 7d)")
	dry := fs.Bool("dry-run", false, "show who would gain access, change nothing")
	var zones multi
	fs.Var(&zones, "zone", "only from these network zones (repeatable)")
	mfa := fs.Bool("mfa", false, "require MFA for this access")
	deny := fs.Bool("deny", false, "block WHO from APP regardless of other grants (no roles)")
	usageFor(fs, "grant WHO APP [ROLE...] [-zone lan] [-for 7d] [-mfa] [-deny] [-dry-run]\n  WHO is a username, group:SLUG or sa:SLUG")
	pos, err := parseFlags(fs, args, 2)
	if err != nil {
		return err
	}
	who, err := c.resolvePrincipal(pos[0])
	if err != nil {
		return err
	}
	body := map[string]any{"principal": who, "app": pos[1], "roles": pos[2:], "deny": *deny}
	if !*deny && len(pos) < 3 {
		return errors.New("name at least one role (see: latch apps get " + pos[1] + "), or use -deny")
	}
	conds := map[string]any{}
	if len(zones) > 0 {
		conds["network.zone"] = map[string]any{"in": zones}
	}
	if *mfa {
		conds["auth.mfa"] = true
	}
	body["conditions"] = conds
	if d, err := parseTTL(*ttl); err != nil {
		return err
	} else if d > 0 {
		body["expires_at"] = time.Now().Add(d).UTC().Format(time.RFC3339)
	}
	if *dry {
		var sim map[string]any
		if err := c.do("POST", "/grants", url.Values{"dry_run": {"true"}}, body, &sim); err != nil {
			return err
		}
		return printSimulation(sim)
	}
	var g map[string]any
	if err := c.do("POST", "/grants", nil, body, &g); err != nil {
		return err
	}
	if *deny {
		return done("Blocked %s from %s (grant %s)", pos[0], pos[1], g["id"])
	}
	return done("Granted %s the %s role(s) on %s (grant %s)", pos[0], strings.Join(pos[2:], ", "), pos[1], g["id"])
}

func printSimulation(sim map[string]any) error {
	if jsonOutput {
		return printJSON(sim)
	}
	changes, _ := sim["changes"].([]any)
	_, _ = fmt.Fprintf(out, "%v user(s) would gain access, %v would lose access.\n", sim["gained"], sim["lost"])
	rows := make([]map[string]any, 0, len(changes))
	for _, ch := range changes {
		rows = append(rows, ch.(map[string]any))
	}
	if len(rows) == 0 {
		return nil
	}
	return printTable(rows, f("USER", "username"), f("APP", "app"), f("BEFORE", "before"), f("AFTER", "after"))
}

func cmdGrants(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("grants list", flag.ContinueOnError)
		app := fs.String("app", "", "only this app")
		who := fs.String("who", "", "only this principal (username, group:SLUG, sa:SLUG)")
		usageFor(fs, "grants list [-app SLUG] [-who WHO]")
		if _, err := parseFlags(fs, args, 0); err != nil {
			return err
		}
		v := url.Values{"app": {*app}}
		if *who != "" {
			p, err := c.resolvePrincipal(*who)
			if err != nil {
				return err
			}
			v.Set("principal", p)
		}
		var p page
		if err := c.do("GET", "/grants", v, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("APP", "app"), f("WHO", "principal"), f("ROLES", "roles"), f("EFFECT", "effect"),
			f("CONDITIONS", "conditions"), f("EXPIRES", "expires_at"), f("ID", "id"))
	case "delete", "revoke", "rm":
		if len(args) < 1 {
			return errors.New("usage: latch grants delete GRANT_ID")
		}
		if err := c.do("DELETE", "/grants/"+args[0], nil, nil, nil); err != nil {
			return err
		}
		return done("Deleted grant %s", args[0])
	}
	return unknownSub("grants", sub, "list, delete")
}

// ---------------------------------------------------------------- policies

func cmdPolicies(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		var p page
		if err := c.do("GET", "/policies", nil, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("NAME", "name"), f("KIND", "kind"), f("ATTACHED TO", "attached_to"),
			col{"STATEMENTS", func(m map[string]any) string { s, _ := m["statements"].([]any); return strconv.Itoa(len(s)) }}, f("ID", "id"))
	case "get", "show":
		if len(args) < 1 {
			return errors.New("usage: latch policies get ID")
		}
		var p page
		if err := c.do("GET", "/policies", nil, nil, &p); err != nil {
			return err
		}
		for _, x := range p.Data {
			if x["id"] == args[0] || x["name"] == args[0] {
				if jsonOutput {
					return printJSON(x)
				}
				b, _ := yaml.Marshal(x)
				_, err := out.Write(b)
				return err
			}
		}
		return fmt.Errorf("no policy %q", args[0])
	case "apply":
		fs := flag.NewFlagSet("policies apply", flag.ContinueOnError)
		file := fs.String("f", "", "policy YAML or JSON file (required); include id and version to update")
		dry := fs.Bool("dry-run", false, "show who would gain or lose access, change nothing")
		usageFor(fs, "policies apply -f FILE [-dry-run]")
		if _, err := parseFlags(fs, args, 0); err != nil {
			return err
		}
		raw, err := os.ReadFile(*file) //nolint:gosec // user-chosen file
		if err != nil {
			return err
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
		if *dry {
			var sim map[string]any
			if err := c.do("POST", "/access/simulate", nil, map[string]any{"put_policies": []any{doc}}, &sim); err != nil {
				return err
			}
			return printSimulation(sim)
		}
		id, _ := doc["id"].(string)
		var res map[string]any
		if id == "" {
			delete(doc, "id")
			delete(doc, "version")
			err = c.do("POST", "/policies", nil, doc, &res)
		} else {
			delete(doc, "id")
			err = c.do("PUT", "/policies/"+id, nil, doc, &res)
		}
		if err != nil {
			return err
		}
		return done("Saved policy %q (id %s, version %v)", res["name"], res["id"], res["version"])
	case "delete", "rm":
		if len(args) < 1 {
			return errors.New("usage: latch policies delete ID")
		}
		if err := c.do("DELETE", "/policies/"+args[0], nil, nil, nil); err != nil {
			return err
		}
		return done("Deleted policy %s", args[0])
	}
	return unknownSub("policies", sub, "list, get, apply, delete")
}

// ---------------------------------------------------------------- keys & service accounts

func cmdKeys(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("keys list", flag.ContinueOnError)
		owner := fs.String("owner", "", "only keys of this owner (username or sa:SLUG)")
		usageFor(fs, "keys list [-owner WHO]")
		if _, err := parseFlags(fs, args, 0); err != nil {
			return err
		}
		v := url.Values{}
		if *owner != "" {
			p, err := c.resolvePrincipal(*owner)
			if err != nil {
				return err
			}
			v.Set("owner", p)
		}
		var p page
		if err := c.do("GET", "/api-keys", v, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("NAME", "name"), f("OWNER", "owner"), f("PREFIX", "prefix"), f("SCOPES", "scopes"),
			f("EXPIRES", "expires_at"), f("LAST USED", "last_used_at"), f("REVOKED", "revoked"), f("ID", "id"))
	case "create", "add":
		fs := flag.NewFlagSet("keys create", flag.ContinueOnError)
		owner := fs.String("owner", "", "who the key acts as: username or sa:SLUG (default: you)")
		ttl := fs.String("for", "", "expires after this long (e.g. 90d)")
		var scopes multi
		fs.Var(&scopes, "scope", "limit to actions, e.g. latchkey:*.read (repeatable)")
		usageFor(fs, "keys create NAME [-owner WHO] [-scope S] [-for 90d]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		ownerP := ""
		if *owner == "" {
			var me map[string]any
			if err := c.do("GET", "/me", nil, nil, &me); err != nil {
				return err
			}
			ownerP = str(me["principal"])
		} else if ownerP, err = c.resolvePrincipal(*owner); err != nil {
			return err
		}
		d, err := parseTTL(*ttl)
		if err != nil {
			return err
		}
		var k map[string]any
		if err := c.do("POST", "/api-keys", nil, map[string]any{"owner": ownerP, "name": pos[0], "scopes": scopes, "ttl_seconds": int64(d.Seconds())}, &k); err != nil {
			return err
		}
		if jsonOutput {
			return printJSON(k)
		}
		_, err = fmt.Fprintf(out, "Created key %q for %s. It is shown once; store it now:\n\n  %s\n", pos[0], ownerP, k["token"])
		return err
	case "revoke", "delete", "rm":
		if len(args) < 1 {
			return errors.New("usage: latch keys revoke KEY_ID")
		}
		if err := c.do("DELETE", "/api-keys/"+args[0], nil, nil, nil); err != nil {
			return err
		}
		return done("Revoked key %s", args[0])
	}
	return unknownSub("keys", sub, "list, create, revoke")
}

func cmdServiceAccounts(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "list")
	switch sub {
	case "list", "ls":
		var p page
		if err := c.do("GET", "/service-accounts", nil, nil, &p); err != nil {
			return err
		}
		return printTable(p.Data, f("SLUG", "slug"), f("NAME", "name"), f("DISABLED", "disabled"), f("DESCRIPTION", "description"))
	case "add", "create":
		fs := flag.NewFlagSet("sa add", flag.ContinueOnError)
		name := fs.String("name", "", "display name (default: the slug)")
		desc := fs.String("description", "", "what it is for")
		usageFor(fs, "sa add SLUG [-name N] [-description D]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		if *name == "" {
			*name = pos[0]
		}
		if err := c.do("POST", "/service-accounts", nil, map[string]any{"slug": pos[0], "name": *name, "description": *desc}, nil); err != nil {
			return err
		}
		return done("Created service account sa:%s — give it access with `latch grant sa:%s APP ROLE` and a key with `latch keys create NAME -owner sa:%s`", pos[0], pos[0], pos[0])
	case "disable", "enable":
		if len(args) < 1 {
			return fmt.Errorf("usage: latch sa %s SLUG", sub)
		}
		if err := c.do("PUT", "/service-accounts/"+args[0]+"/disabled", nil, map[string]any{"disabled": sub == "disable"}, nil); err != nil {
			return err
		}
		return done("Service account %s %sd", args[0], sub)
	case "delete", "rm":
		fs := flag.NewFlagSet("sa delete", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		usageFor(fs, "sa delete SLUG [-yes]")
		pos, err := parseFlags(fs, args, 1)
		if err != nil {
			return err
		}
		if !confirm(fmt.Sprintf("Delete service account %s, its grants and keys?", pos[0]), *yes) {
			return errors.New("cancelled")
		}
		if err := c.do("DELETE", "/service-accounts/"+pos[0], nil, nil, nil); err != nil {
			return err
		}
		return done("Deleted service account %s", pos[0])
	}
	return unknownSub("sa", sub, "list, add, disable, enable, delete")
}

// ---------------------------------------------------------------- audit & explain

func cmdAudit(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	n := fs.Int("n", 30, "how many events")
	action := fs.String("action", "", "only this action, e.g. user.disabled")
	actor := fs.String("actor", "", "only this actor (username, sa:SLUG, cli, system)")
	usageFor(fs, "audit [-n 30] [-action A] [-actor WHO]")
	if _, err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	v := url.Values{"limit": {strconv.Itoa(*n)}, "action": {*action}}
	if *actor != "" {
		a := *actor
		if !strings.Contains(a, ":") && a != "cli" && a != "system" {
			if a, err = c.resolvePrincipal(a); err != nil {
				return err
			}
		}
		v.Set("actor", a)
	}
	var p page
	if err := c.do("GET", "/audit", v, nil, &p); err != nil {
		return err
	}
	return printTable(p.Data, f("TIME", "ts"), f("ACTOR", "actor"), f("ACTION", "action"),
		col{"TARGET", func(m map[string]any) string { return str(m["target_type"]) + " " + short(m["target_id"]) }}, f("IP", "ip"), f("DETAILS", "data"))
}

// remoteExplain asks the server to explain a decision.
func remoteExplain(subject, action, resource, ip string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	who, err := c.resolvePrincipal(subject)
	if err != nil {
		return err
	}
	var d map[string]any
	if err := c.do("POST", "/access/explain", nil, map[string]any{"subject": who, "action": action, "resource": resource, "ip": ip}, &d); err != nil {
		return err
	}
	if jsonOutput {
		return printJSON(d)
	}
	_, err = fmt.Fprint(out, d["explanation"])
	return err
}

// readSecret reads a secret from a file, or from the terminal without echo
// when stdin is a terminal (plain line read otherwise, e.g. piped input).
func readSecret(file, prompt string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file) //nolint:gosec // user-chosen file
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) { //nolint:gosec // fd fits in int
		b, err := term.ReadPassword(int(os.Stdin.Fd())) //nolint:gosec // fd fits in int
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// cmdAccess shows the access matrix: latch access matrix [-users]
func cmdAccess(args []string) error {
	c, err := newClient()
	if err != nil {
		return err
	}
	sub, args := subcommand(args, "matrix")
	if sub != "matrix" {
		return unknownSub("access", sub, "")
	}
	fs := flag.NewFlagSet("access matrix", flag.ContinueOnError)
	users := fs.Bool("users", false, "show each user's effective access instead of group grants")
	usageFor(fs, "access matrix [-users]")
	if _, err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	var m map[string]any
	if err := c.do("GET", "/access/matrix", nil, nil, &m); err != nil {
		return err
	}
	if jsonOutput {
		return printJSON(m)
	}
	apps, _ := m["apps"].([]any)
	key := "groups"
	if *users {
		key = "users"
	}
	rowsAny, _ := m[key].([]any)
	cols := []col{f(strings.ToUpper(strings.TrimSuffix(key, "s")), "name")}
	for _, a := range apps {
		slug := str(a.(map[string]any)["slug"])
		cols = append(cols, col{strings.ToUpper(slug), func(r map[string]any) string {
			if *users {
				acc, _ := r["access"].(map[string]any)
				return str(acc[slug])
			}
			gs, _ := r["grants"].(map[string]any)
			list, _ := gs[slug].([]any)
			var parts []string
			for _, g := range list {
				gm := g.(map[string]any)
				p := str(gm["roles"])
				if gm["effect"] == "deny" {
					p = "DENY"
				}
				if gm["conditions"] != nil || gm["expires_at"] != nil {
					p += "*"
				}
				parts = append(parts, p)
			}
			if len(parts) == 0 {
				return "·"
			}
			return strings.Join(parts, " ")
		}})
	}
	rows := make([]map[string]any, 0, len(rowsAny))
	for _, r := range rowsAny {
		rows = append(rows, r.(map[string]any))
	}
	if err := printTable(rows, cols...); err != nil {
		return err
	}
	if !*users {
		_, _ = fmt.Fprintln(out, "* = has conditions or an expiry. Users with direct grants: latch access matrix -users")
	}
	if n, _ := m["custom_policies"].(float64); n > 0 {
		_, _ = fmt.Fprintf(out, "%v custom polic(ies) may also affect access: latch policies list\n", n)
	}
	return nil
}
