package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// dsnFlag registers -db and resolves the DSN from, in order: the flag,
// LATCH_DATABASE_DSN, or the file named by LATCH_DATABASE_DSN_FILE (Docker
// secrets).
func dsnFlag(fs *flag.FlagSet) func() (string, error) {
	db := fs.String("db", "", "database DSN (postgres://… or sqlite:///path); default $LATCH_DATABASE_DSN or $LATCH_DATABASE_DSN_FILE")
	return func() (string, error) {
		if *db != "" {
			return *db, nil
		}
		if v := os.Getenv("LATCH_DATABASE_DSN"); v != "" {
			return v, nil
		}
		if f := os.Getenv("LATCH_DATABASE_DSN_FILE"); f != "" {
			b, err := os.ReadFile(f) //nolint:gosec // operator-chosen secret file
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(b)), nil
		}
		return "", errors.New("no database configured: pass -db or set LATCH_DATABASE_DSN")
	}
}

func openStore(ctx context.Context, dsn func() (string, error)) (*store.Store, error) {
	d, err := dsn()
	if err != nil {
		return nil, err
	}
	return store.Open(ctx, d)
}

func cmdMigrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	dsn := dsnFlag(fs)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(), "Usage: latch migrate [up|status] [-db DSN]")
		fs.PrintDefaults()
	}
	sub := "up"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()
	st, err := openStore(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	switch sub {
	case "up":
		if err := st.Migrate(ctx); err != nil {
			return err
		}
		fmt.Printf("database (%s) is up to date\n", st.Dialect())
		return nil
	case "status":
		ms, err := st.MigrationStatuses(ctx)
		if err != nil {
			return err
		}
		for _, m := range ms {
			state := "pending"
			if m.Applied {
				state = "applied " + m.AppliedAt.Format("2006-01-02 15:04")
			}
			fmt.Printf("%05d  %-28s %s\n", m.Version, m.Name, state)
		}
		return nil
	}
	return fmt.Errorf("unknown migrate subcommand %q (want up or status)", sub)
}
