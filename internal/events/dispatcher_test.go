package events

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

func TestDispatcher(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite://:memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st.SetClock(func() time.Time { return now })
	enqueue := func(topic string) {
		if err := st.Tx(ctx, func(q *store.Queries) error {
			return q.Enqueue(ctx, &store.OutboxEvent{RealmID: store.DefaultRealm, Topic: topic})
		}); err != nil {
			t.Fatal(err)
		}
	}
	enqueue("user.created")
	enqueue("grant.created")
	enqueue("boom.now")

	d := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.MaxAttempts = 2
	var users, all int
	d.Handle("user.", "users", func(context.Context, store.OutboxEvent) error { users++; return nil })
	d.Handle("", "all", func(context.Context, store.OutboxEvent) error { all++; return nil })
	d.Handle("boom.", "boom", func(context.Context, store.OutboxEvent) error { return errors.New("downstream unavailable") })

	if n, err := d.RunOnce(ctx); err != nil || n != 3 {
		t.Fatalf("first batch n=%d err=%v", n, err)
	}
	if users != 1 || all != 3 {
		t.Fatalf("routing: users=%d all=%d", users, all)
	}
	if n, _ := d.RunOnce(ctx); n != 0 {
		t.Fatalf("failed event retried before its backoff: %d", n)
	}
	now = now.Add(time.Minute)
	if n, _ := d.RunOnce(ctx); n != 1 {
		t.Fatalf("retry after backoff: %d", n)
	}
	now = now.Add(time.Hour)
	if n, _ := d.RunOnce(ctx); n != 0 {
		t.Fatal("event should be dead after MaxAttempts")
	}
	var dead int
	if err := st.Tx(ctx, func(q *store.Queries) error {
		evs, err := q.ClaimDue(ctx, 10)
		dead = len(evs)
		return err
	}); err != nil || dead != 0 {
		t.Fatalf("dead event still due: %d %v", dead, err)
	}
	d.Handle("panic.", "panicky", func(context.Context, store.OutboxEvent) error { panic("bug") })
	enqueue("panic.now")
	if n, err := d.RunOnce(ctx); err != nil || n != 1 {
		t.Fatalf("a panicking handler must not break the batch: n=%d err=%v", n, err)
	}
}
