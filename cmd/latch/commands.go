package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/authz"
	"github.com/sachin-acharya-projects/latchkey/internal/core/access"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
	"github.com/sachin-acharya-projects/latchkey/internal/version"
)

func cmdVersion() error {
	fmt.Println("latch", version.String())
	return nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, strings.Split(v, ",")...); return nil }

func cmdExplain(args []string) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	var (
		file               = fs.String("f", "", "policy bundle YAML (roles, grants, policies); offline alternative to -db")
		subject            = fs.String("subject", "", "principal, e.g. user:alice")
		action             = fs.String("action", "", "action, e.g. jellyfin:access (default <app>:access)")
		resource           = fs.String("resource", "", "resource, e.g. lk:jellyfin")
		ip                 = fs.String("ip", "", "client IP")
		acr                = fs.String("acr", "", "sign-in strength: bronze|silver|gold")
		proto              = fs.String("protocol", "", "fwdauth|oidc|ldap|saml|api")
		authAge            = fs.Duration("auth-age", -1, "time since sign-in (implies a session), e.g. 10m")
		asJSON             = fs.Bool("json", false, "print the full decision trace as JSON")
		groups, zones, amr listFlag
	)
	dsn := dsnFlag(fs)
	fs.Var(&groups, "group", "effective group (repeatable or comma-separated)")
	fs.Var(&zones, "zone", "network zone of the client (repeatable)")
	fs.Var(&amr, "amr", "sign-in methods used, e.g. pwd,otp (implies a session)")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(), "Usage: latch explain (-db DSN | -f bundle.yaml) -subject user:alice -resource lk:jellyfin [flags]")
		fs.PrintDefaults()
	}
	pos, err := parseFlags(fs, args, 0)
	if err != nil {
		return err
	}
	// Remote form: latch explain WHO APP [-action A] [-ip IP]
	if *file == "" && fs.Lookup("db").Value.String() == "" && len(pos) >= 2 {
		res := pos[1]
		if !strings.HasPrefix(res, "lk:") {
			res = "lk:" + res
		}
		return remoteExplain(pos[0], *action, res, *ip)
	}
	if *subject == "" || *resource == "" {
		fs.Usage()
		return errors.New("-subject and -resource are required (or use: latch explain WHO APP)")
	}
	typ, id, ok := strings.Cut(*subject, ":")
	if !ok {
		return fmt.Errorf("subject must look like type:id, got %q", *subject)
	}
	if *action == "" {
		*action = authz.AppOf(*resource) + ":access"
	}
	var src authz.Source
	if *file != "" {
		b, err := authz.LoadBundle(*file)
		if err != nil {
			return err
		}
		if src, err = b.Source(); err != nil {
			return err
		}
	} else {
		ctx := context.Background()
		st, err := openStore(ctx, dsn)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		if src, err = access.NewSource(ctx, st, store.DefaultRealm); err != nil {
			return err
		}
		// Use the user's stored groups when no -group was given.
		if typ == "user" && len(groups) == 0 {
			if gs, err := st.Q().EffectiveGroupSlugs(ctx, store.DefaultRealm, id); err == nil {
				groups = gs
			}
		}
	}
	ctx := authz.Context{Zones: zones, AMR: amr, ACR: *acr, Protocol: *proto}
	if *ip != "" {
		addr, err := netip.ParseAddr(*ip)
		if err != nil {
			return err
		}
		ctx.IP = addr
	}
	if len(amr) > 0 || *acr != "" || *authAge >= 0 {
		ctx.Authenticated = true
		if *authAge >= 0 {
			ctx.AuthTime = time.Now().Add(-*authAge)
		}
	}
	d := authz.NewEngine(src, nil).Decide(authz.Request{
		Subject:  authz.Subject{Type: typ, ID: id, Groups: groups},
		Action:   *action,
		Resource: *resource,
		Context:  ctx,
	})
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	}
	fmt.Print(d.Explain())
	return nil
}
