// Package events delivers outbox events (ADR-0013) to handlers: webhooks
// (P6), SCIM provisioning (P4), email (later). Delivery is at least once,
// so handlers must be idempotent; use the event ID as the idempotency key.
package events

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Handler processes one event. Returning an error schedules a retry.
type Handler func(ctx context.Context, e store.OutboxEvent) error

type route struct {
	prefix  string // topic prefix, "" = all topics
	name    string
	handler Handler
}

// Dispatcher polls the outbox and runs handlers.
type Dispatcher struct {
	st     *store.Store
	log    *slog.Logger
	routes []route
	wake   chan struct{}

	// Tunables (defaults set by New).
	PollInterval time.Duration // idle polling period
	BatchSize    int
	MaxAttempts  int           // then the event is moved to "dead"
	BaseBackoff  time.Duration // doubled per attempt, capped at MaxBackoff
	MaxBackoff   time.Duration
	KeepDone     time.Duration // delivered events are purged after this
}

// New returns a dispatcher with sensible defaults.
func New(st *store.Store, log *slog.Logger) *Dispatcher {
	return &Dispatcher{st: st, log: log, wake: make(chan struct{}, 1),
		PollInterval: 2 * time.Second, BatchSize: 50, MaxAttempts: 10,
		BaseBackoff: 5 * time.Second, MaxBackoff: 30 * time.Minute, KeepDone: 7 * 24 * time.Hour}
}

// Handle registers a handler for topics starting with prefix ("" = all).
// Every matching handler must succeed for the event to count as delivered.
func (d *Dispatcher) Handle(prefix, name string, h Handler) {
	d.routes = append(d.routes, route{prefix, name, h})
}

// Notify wakes the dispatcher early (call after a commit that queued events).
func (d *Dispatcher) Notify() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Run processes events until ctx ends.
func (d *Dispatcher) Run(ctx context.Context) {
	purge := time.NewTicker(time.Hour)
	defer purge.Stop()
	for {
		n, err := d.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			d.log.Error("outbox: batch failed", "err", err)
		}
		if n == d.BatchSize {
			continue // more may be waiting
		}
		select {
		case <-ctx.Done():
			return
		case <-d.wake:
		case <-time.After(d.PollInterval):
		case <-purge.C:
			if n, err := d.st.Q().PurgeDone(ctx, time.Now().Add(-d.KeepDone)); err != nil {
				d.log.Warn("outbox: purge failed", "err", err)
			} else if n > 0 {
				d.log.Debug("outbox: purged delivered events", "count", n)
			}
		}
	}
}

// RunOnce claims and processes one batch; it returns how many events it
// claimed. The batch runs in one transaction so several Latchkey instances
// on Postgres never process the same event (FOR UPDATE SKIP LOCKED).
func (d *Dispatcher) RunOnce(ctx context.Context) (int, error) {
	n := 0
	err := d.st.Tx(ctx, func(q *store.Queries) error {
		evs, err := q.ClaimDue(ctx, d.BatchSize)
		if err != nil {
			return err
		}
		n = len(evs)
		for _, e := range evs {
			if herr := d.deliver(ctx, e); herr != nil {
				dead := e.Attempts+1 >= d.MaxAttempts
				backoff := min(d.BaseBackoff<<min(e.Attempts, 20), d.MaxBackoff)
				if dead {
					d.log.Error("outbox: event failed permanently", "id", e.ID, "topic", e.Topic, "attempts", e.Attempts+1, "err", herr)
				} else {
					d.log.Warn("outbox: event failed, will retry", "id", e.ID, "topic", e.Topic, "in", backoff.String(), "err", herr)
				}
				if err := q.MarkFailed(ctx, e.ID, herr.Error(), time.Now().Add(backoff), dead); err != nil {
					return err
				}
				continue
			}
			if err := q.MarkDone(ctx, e.ID); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func (d *Dispatcher) deliver(ctx context.Context, e store.OutboxEvent) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("handler panicked: %v", p)
		}
	}()
	var errs []string
	for _, r := range d.routes {
		if !strings.HasPrefix(e.Topic, r.prefix) {
			continue
		}
		if herr := r.handler(ctx, e); herr != nil {
			errs = append(errs, r.name+": "+herr.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}
