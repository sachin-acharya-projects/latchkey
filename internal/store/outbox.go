package store

import (
	"context"
	"time"
)

// OutboxEvent is a domain event awaiting delivery (ADR-0013).
type OutboxEvent struct {
	ID             int64
	RealmID        string
	Topic          string
	Payload        map[string]any
	IdempotencyKey *string
	State          string // pending | done | dead
	Attempts       int
	NextAttemptAt  time.Time
	LastError      string
	CreatedAt      time.Time
}

// Enqueue writes an event. Call it inside the same Tx as the change it
// describes so the event exists if and only if the change committed. A
// repeated idempotency key is ignored.
func (q *Queries) Enqueue(ctx context.Context, e *OutboxEvent) error {
	if !q.inTx {
		return ErrNeedTx
	}
	now := q.now()
	if e.Payload == nil {
		e.Payload = map[string]any{}
	}
	e.State, e.NextAttemptAt, e.CreatedAt = "pending", now, now
	_, err := q.q.ExecContext(ctx, `INSERT INTO outbox (realm_id, topic, payload, idempotency_key, state, attempts, next_attempt_at, last_error, created_at)
		VALUES ($1,$2,$3,$4,'pending',0,$5,'',$5) ON CONFLICT (idempotency_key) DO NOTHING`,
		e.RealmID, e.Topic, J(e.Payload), e.IdempotencyKey, now)
	return mapErr(err)
}

// ClaimDue returns up to limit pending events whose time has come, oldest
// first. On Postgres inside a Tx the rows are locked (SKIP LOCKED) so several
// workers never take the same event.
func (q *Queries) ClaimDue(ctx context.Context, limit int) ([]OutboxEvent, error) {
	lock := ""
	if q.s.dialect == Postgres && q.inTx {
		lock = " FOR UPDATE SKIP LOCKED"
	}
	rows, err := q.q.QueryContext(ctx, `SELECT id, realm_id, topic, payload, idempotency_key, state, attempts, next_attempt_at, last_error, created_at
		FROM outbox WHERE state='pending' AND next_attempt_at <= $1 ORDER BY id LIMIT $2`+lock, q.now(), clampLimit(limit))
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, func(r interface{ Scan(...any) error }) (OutboxEvent, error) {
		var e OutboxEvent
		var p JSON[map[string]any]
		err := r.Scan(&e.ID, &e.RealmID, &e.Topic, &p, &e.IdempotencyKey, &e.State, &e.Attempts, &e.NextAttemptAt, &e.LastError, &e.CreatedAt)
		e.Payload = p.V
		return e, mapErr(err)
	})
}

// MarkDone records successful delivery.
func (q *Queries) MarkDone(ctx context.Context, id int64) error {
	res, err := q.q.ExecContext(ctx, `UPDATE outbox SET state='done', attempts=attempts+1, last_error='' WHERE id=$1`, id)
	return checkOne(res, err, false)
}

// MarkFailed records a failed attempt and schedules a retry, or moves the
// event to the dead state when dead is true.
func (q *Queries) MarkFailed(ctx context.Context, id int64, msg string, retryAt time.Time, dead bool) error {
	state := "pending"
	if dead {
		state = "dead"
	}
	res, err := q.q.ExecContext(ctx, `UPDATE outbox SET state=$1, attempts=attempts+1, last_error=$2, next_attempt_at=$3 WHERE id=$4`,
		state, msg, retryAt.UTC().Truncate(time.Microsecond), id)
	return checkOne(res, err, false)
}

// PurgeDone deletes delivered events older than the cutoff.
func (q *Queries) PurgeDone(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := q.q.ExecContext(ctx, `DELETE FROM outbox WHERE state='done' AND created_at < $1`, olderThan.UTC())
	if err != nil {
		return 0, mapErr(err)
	}
	return res.RowsAffected()
}
