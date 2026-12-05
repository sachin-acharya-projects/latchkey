// Package store is Latchkey's persistence layer. One set of portable SQL runs
// on Postgres (pgx) and SQLite (modernc, pure Go); see ADR-0003.
//
// Only the core layer may import this package (enforced by depguard).
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver
)

// Dialect identifies the SQL engine.
type Dialect string

// Supported dialects.
const (
	Postgres Dialect = "postgres"
	SQLite   Dialect = "sqlite"
)

// DefaultRealm is the id (and slug) of the realm created on first migration.
const DefaultRealm = "default"

// Sentinel errors. Callers match them with errors.Is.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")           // unique constraint
	ErrStale    = errors.New("modified by someone else") // optimistic version mismatch
	ErrInUse    = errors.New("still referenced")         // foreign key
)

// querier is satisfied by *sql.DB and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Store is the database handle. Use Q for single statements and Tx for
// multi-statement units of work.
type Store struct {
	db      *sql.DB
	dialect Dialect
	now     func() time.Time
}

// Open connects using a DSN:
//
//	postgres://user:pass@host/db?sslmode=disable
//	sqlite:///var/lib/latchkey/latchkey.db
//	sqlite://:memory:
func Open(ctx context.Context, dsn string) (*Store, error) {
	var (
		db      *sql.DB
		err     error
		dialect Dialect
	)
	switch {
	case strings.HasPrefix(dsn, "postgres://"), strings.HasPrefix(dsn, "postgresql://"):
		dialect = Postgres
		db, err = sql.Open("pgx", dsn)
		if err == nil {
			db.SetMaxOpenConns(10)
			db.SetConnMaxIdleTime(5 * time.Minute)
		}
	case strings.HasPrefix(dsn, "sqlite://"):
		dialect = SQLite
		path := strings.TrimPrefix(dsn, "sqlite://")
		pragmas := "_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
		if path != ":memory:" {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return nil, fmt.Errorf("create database directory: %w", err)
			}
		}
		if path == ":memory:" {
			db, err = sql.Open("sqlite", "file::memory:?"+pragmas+"&_time_format=sqlite")
		} else {
			db, err = sql.Open("sqlite", "file:"+path+"?"+pragmas+"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_time_format=sqlite")
		}
		if err == nil {
			// One connection: serializes writers (fine at home scale) and keeps
			// an in-memory database alive for the life of the handle.
			db.SetMaxOpenConns(1)
		}
	default:
		return nil, fmt.Errorf("unsupported database DSN (want postgres:// or sqlite://)")
	}
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect %s: %w", dialect, err)
	}
	return &Store{db: db, dialect: dialect, now: time.Now}, nil
}

// Close releases the connection pool.
func (s *Store) Close() error { return s.db.Close() }

// Dialect reports the SQL engine in use.
func (s *Store) Dialect() Dialect { return s.dialect }

// SetClock overrides the clock (tests).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Q runs statements directly on the pool.
func (s *Store) Q() *Queries { return &Queries{q: s.db, s: s} }

// Tx runs fn in a transaction. It commits if fn returns nil and rolls back
// otherwise (including on panic).
func (s *Store) Tx(ctx context.Context, fn func(q *Queries) error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(&Queries{q: tx, s: s, inTx: true}); err != nil {
		return err
	}
	return tx.Commit()
}

// Queries groups all statements; obtain one from Store.Q or Store.Tx.
type Queries struct {
	q    querier
	s    *Store
	inTx bool
}

func (q *Queries) now() time.Time { return q.s.now().UTC().Truncate(time.Microsecond) }

// NewID returns a time-ordered UUIDv7 string.
func NewID() string { return uuid.Must(uuid.NewV7()).String() }

// mapErr converts driver errors into sentinel errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return fmt.Errorf("%w: %s", ErrConflict, pg.ConstraintName)
		case "23503":
			return fmt.Errorf("%w: %s", ErrInUse, pg.ConstraintName)
		}
		return err
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"), strings.Contains(msg, "PRIMARY KEY constraint failed"):
		return fmt.Errorf("%w: %s", ErrConflict, msg)
	case strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return fmt.Errorf("%w: %s", ErrInUse, msg)
	}
	return err
}

// checkOne turns "0 rows affected" into ErrNotFound or ErrStale.
func checkOne(res sql.Result, err error, versioned bool) error {
	if err != nil {
		return mapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		if versioned {
			return ErrStale
		}
		return ErrNotFound
	}
	return nil
}

// IsAuthError reports whether err is the database rejecting the credentials
// (wrong user or password). Retrying will not help.
func IsAuthError(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "28P01" || pg.Code == "28000"
	}
	return false
}
