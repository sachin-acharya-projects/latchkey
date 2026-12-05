package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/sachin-acharya-projects/latchkey/internal/authn"
	"github.com/sachin-acharya-projects/latchkey/internal/core"
	lkcrypto "github.com/sachin-acharya-projects/latchkey/internal/crypto"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

func cmdAdmin(args []string) error {
	if len(args) == 0 || args[0] != "create-owner" {
		return fmt.Errorf("usage: latch admin create-owner -username <name> [-email <addr>] [-force]")
	}
	fs := flag.NewFlagSet("admin create-owner", flag.ContinueOnError)
	dsn := dsnFlag(fs)
	username := fs.String("username", "", "owner's username (required)")
	email := fs.String("email", "", "owner's email (optional)")
	force := fs.Bool("force", false, "add another owner even if one exists")
	pwFile := fs.String("password-file", "", "read the owner's sign-in password from this file (default: prompt; -no-password to skip)")
	noPassword := fs.Bool("no-password", false, "do not set a sign-in password (API key only)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *username == "" {
		fs.Usage()
		return fmt.Errorf("-username is required")
	}
	ctx := context.Background()
	st, err := openStore(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	password := ""
	if !*noPassword {
		if password, err = readSecret(*pwFile, "Sign-in password for "+*username+" (10+ characters): "); err != nil {
			return err
		}
		if err := authn.CheckPassword(password, *username); err != nil {
			return err
		}
	}
	svc := core.New(st, store.DefaultRealm, nil)
	u, token, err := svc.CreateOwner(ctx, core.Actor{ID: "cli"}, *username, *email, *force)
	if err != nil {
		return err
	}
	if password != "" {
		// Encryption is only needed for TOTP secrets, which are not touched here.
		box, _ := lkcrypto.NewBox(make([]byte, 32))
		if err := core.NewAuth(st, svc, box, core.AuthConfig{}).SetPassword(ctx, core.Actor{ID: "cli"}, u.ID, password, false); err != nil {
			return err
		}
		fmt.Println("Sign-in password set. You will be asked to set up two-step verification at first sign-in (required for admins).")
	}
	fmt.Printf("Created owner %q (id %s).\n\n", u.Username, u.ID)
	fmt.Printf("API key (shown once, store it in your password manager):\n\n  %s\n\n", token)
	fmt.Println("Use it as:  curl -H 'Authorization: Bearer <key>' https://auth.<your-domain>/api/v1/me")
	fmt.Println("A running server picks up the change within about 5 seconds.")
	return nil
}
