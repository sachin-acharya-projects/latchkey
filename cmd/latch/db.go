package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/sachin-acharya-projects/latchkey/internal/config"
	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// dsnFlag registers -db and -config. The DSN comes from -db, or else from
// the configuration (file named by -config / $LATCH_CONFIG_FILE, then LATCH_*
// env vars: either LATCH_DATABASE_DSN(_FILE) or the server-configs style
// LATCH_DATABASE_HOST/NAME/USER/PASSWORD_FILE).
func dsnFlag(fs *flag.FlagSet) func() (string, error) {
	db := fs.String("db", "", "database DSN (postgres://… or sqlite:///path); overrides the configuration")
	cfgPath := fs.String("config", os.Getenv("LATCH_CONFIG_FILE"), "TOML config file (optional; env vars override it)")
	return func() (string, error) {
		if *db != "" {
			return *db, nil
		}
		cfg, err := config.Load(*cfgPath, nil)
		if err != nil {
			return "", err
		}
		return cfg.Database.ConnString(nil)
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
