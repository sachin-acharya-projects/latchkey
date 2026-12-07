package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"strings"
	"testing/fstest"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

var typeTokens = map[Dialect]*strings.Replacer{
	Postgres: strings.NewReplacer(
		"{{JSON}}", "JSONB", "{{TS}}", "TIMESTAMPTZ", "{{BOOL}}", "BOOLEAN",
		"{{BYTES}}", "BYTEA", "{{SERIAL_PK}}", "BIGSERIAL PRIMARY KEY"),
	SQLite: strings.NewReplacer(
		"{{JSON}}", "TEXT", "{{TS}}", "TIMESTAMP", "{{BOOL}}", "BOOLEAN",
		"{{BYTES}}", "BLOB", "{{SERIAL_PK}}", "INTEGER PRIMARY KEY AUTOINCREMENT"),
}

// renderedMigrations returns the migration files with type tokens replaced
// for the dialect, as an in-memory filesystem goose can read.
func renderedMigrations(d Dialect) (fs.FS, error) {
	rep, ok := typeTokens[d]
	if !ok {
		return nil, fmt.Errorf("no migrations for dialect %q", d)
	}
	out := fstest.MapFS{}
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		raw, err := fs.ReadFile(migrationFiles, "migrations/"+e.Name())
		if err != nil {
			return nil, err
		}
		sql := rep.Replace(string(raw))
		if strings.Contains(sql, "{{") {
			return nil, fmt.Errorf("%s: unknown type token left after rendering", e.Name())
		}
		out[e.Name()] = &fstest.MapFile{Data: []byte(sql)}
	}
	return out, nil
}

func (s *Store) provider() (*goose.Provider, error) {
	fsys, err := renderedMigrations(s.dialect)
	if err != nil {
		return nil, err
	}
	if s.dialect == SQLite {
		// One connection: migrations are already serialized.
		return goose.NewProvider(goose.DialectSQLite3, s.db, fsys)
	}
	// Postgres: several processes (the server, `latch admin …` via docker
	// exec, a second instance) may start at once. An advisory lock makes them
	// migrate one after another instead of racing on CREATE TABLE.
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, err
	}
	return goose.NewProvider(goose.DialectPostgres, s.db, fsys, goose.WithSessionLocker(locker))
}

// Migrate applies all pending migrations and makes sure the default realm
// exists. It is safe to run on every start.
func (s *Store) Migrate(ctx context.Context) error {
	p, err := s.provider()
	if err != nil {
		return err
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO realms (id, slug, name, created_at) VALUES ($1, $1, 'Default', $2) ON CONFLICT (id) DO NOTHING`,
		DefaultRealm, s.now().UTC().Truncate(time.Microsecond))
	return mapErr(err)
}

// MigrationStatus describes one migration.
type MigrationStatus struct {
	Version   int64
	Name      string
	Applied   bool
	AppliedAt time.Time
}

// MigrationStatuses lists all known migrations and whether they are applied.
func (s *Store) MigrationStatuses(ctx context.Context) ([]MigrationStatus, error) {
	p, err := s.provider()
	if err != nil {
		return nil, err
	}
	st, err := p.Status(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]MigrationStatus, 0, len(st))
	for _, m := range st {
		out = append(out, MigrationStatus{
			Version: m.Source.Version, Name: m.Source.Path,
			Applied: m.State == goose.StateApplied, AppliedAt: m.AppliedAt,
		})
	}
	return out, nil
}
