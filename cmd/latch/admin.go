package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/sachin-acharya-projects/latchkey/internal/core"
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
	svc := core.New(st, store.DefaultRealm, nil)
	u, token, err := svc.CreateOwner(ctx, core.Actor{ID: "cli"}, *username, *email, *force)
	if err != nil {
		return err
	}
	fmt.Printf("Created owner %q (id %s).\n\n", u.Username, u.ID)
	fmt.Printf("API key (shown once, store it in your password manager):\n\n  %s\n\n", token)
	fmt.Println("Use it as:  curl -H 'Authorization: Bearer <key>' https://auth.<your-domain>/api/v1/me")
	fmt.Println("A running server picks up the change within about 5 seconds.")
	return nil
}
