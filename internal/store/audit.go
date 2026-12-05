package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// AuditEvent is one entry of the hash-chained audit log.
//
//	hash = SHA-256(prev_hash || canonical JSON of the event without seq/hashes)
//
// The chain is global (all realms), so deleting or editing any row breaks
// every later hash. VerifyAudit recomputes it.
type AuditEvent struct {
	Seq        int64
	RealmID    string
	TS         time.Time
	Actor      string // user:<id> | sa:<slug> | system | cli
	Action     string // e.g. user.created, grant.deleted
	TargetType string
	TargetID   string
	IP         string
	UserAgent  string
	Data       map[string]any
	PrevHash   []byte
	Hash       []byte
}

var genesisHash = make([]byte, sha256.Size)

type auditCanonical struct {
	RealmID    string         `json:"realm_id"`
	TS         string         `json:"ts"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	IP         string         `json:"ip"`
	UserAgent  string         `json:"user_agent"`
	Data       map[string]any `json:"data"`
}

func auditHash(prev []byte, e *AuditEvent) ([]byte, error) {
	b, err := json.Marshal(auditCanonical{e.RealmID, e.TS.UTC().Format(time.RFC3339Nano), e.Actor, e.Action,
		e.TargetType, e.TargetID, e.IP, e.UserAgent, e.Data})
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(b)
	return h.Sum(nil), nil
}

// normalizeData round-trips data through JSON so the hash computed now
// matches the one recomputed from the stored row later.
func normalizeData(d map[string]any) (map[string]any, error) {
	if d == nil {
		return map[string]any{}, nil
	}
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(b, &out)
}

// ErrNeedTx is returned by operations that must run inside Store.Tx.
var ErrNeedTx = errors.New("operation requires a transaction")

// AppendAudit adds an event to the chain. It must run inside Store.Tx so the
// audit entry commits atomically with the change it records.
func (q *Queries) AppendAudit(ctx context.Context, e *AuditEvent) error {
	if !q.inTx {
		return ErrNeedTx
	}
	if q.s.dialect == Postgres {
		// Serialize chain writers; released at commit/rollback.
		if _, err := q.q.ExecContext(ctx, `SELECT pg_advisory_xact_lock(7310585)`); err != nil {
			return mapErr(err)
		}
	}
	prev := genesisHash
	err := q.q.QueryRowContext(ctx, `SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(mapErr(err), ErrNotFound) {
		return mapErr(err)
	}
	if e.TS.IsZero() {
		e.TS = q.now()
	}
	e.TS = e.TS.UTC().Truncate(time.Microsecond)
	if e.Data, err = normalizeData(e.Data); err != nil {
		return fmt.Errorf("audit data: %w", err)
	}
	e.PrevHash = prev
	if e.Hash, err = auditHash(prev, e); err != nil {
		return err
	}
	return mapErr(q.q.QueryRowContext(ctx, `INSERT INTO audit_events (realm_id, ts, actor, action, target_type, target_id, ip, user_agent, data, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING seq`,
		e.RealmID, e.TS, e.Actor, e.Action, e.TargetType, e.TargetID, e.IP, e.UserAgent, J(e.Data), e.PrevHash, e.Hash).Scan(&e.Seq))
}

const auditCols = `seq, realm_id, ts, actor, action, target_type, target_id, ip, user_agent, data, prev_hash, hash`

func scanAudit(row interface{ Scan(...any) error }) (AuditEvent, error) {
	var e AuditEvent
	var d JSON[map[string]any]
	err := row.Scan(&e.Seq, &e.RealmID, &e.TS, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &e.IP, &e.UserAgent, &d, &e.PrevHash, &e.Hash)
	e.Data = d.V
	if e.Data == nil {
		e.Data = map[string]any{}
	}
	return e, mapErr(err)
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	TargetType, TargetID, Actor, Action string
	Before                              int64 // seq cursor (exclusive); 0 = newest
	Limit                               int
}

// ListAudit returns events newest first.
func (q *Queries) ListAudit(ctx context.Context, realm string, f AuditFilter) ([]AuditEvent, error) {
	before := f.Before
	if before <= 0 {
		before = 1<<62 - 1
	}
	rows, err := q.q.QueryContext(ctx, `SELECT `+auditCols+` FROM audit_events WHERE realm_id=$1 AND seq < $2
		AND ($3='' OR target_type=$3) AND ($4='' OR target_id=$4) AND ($5='' OR actor=$5) AND ($6='' OR action=$6)
		ORDER BY seq DESC LIMIT $7`, realm, before, f.TargetType, f.TargetID, f.Actor, f.Action, clampLimit(f.Limit))
	if err != nil {
		return nil, mapErr(err)
	}
	return collect(rows, scanAudit)
}

// AuditBreak describes where the chain stops verifying.
type AuditBreak struct {
	Seq    int64
	Reason string
}

func (b *AuditBreak) Error() string {
	return fmt.Sprintf("audit chain broken at seq %d: %s", b.Seq, b.Reason)
}

// VerifyAudit walks the whole chain in order and returns the number of
// events checked, or an *AuditBreak describing the first inconsistency.
func (q *Queries) VerifyAudit(ctx context.Context) (int, error) {
	rows, err := q.q.QueryContext(ctx, `SELECT `+auditCols+` FROM audit_events ORDER BY seq`)
	if err != nil {
		return 0, mapErr(err)
	}
	defer func() { _ = rows.Close() }()
	prev, n := genesisHash, 0
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return n, err
		}
		if !bytes.Equal(e.PrevHash, prev) {
			return n, &AuditBreak{e.Seq, "prev_hash does not match the previous event (an event was removed or reordered)"}
		}
		h, err := auditHash(prev, &e)
		if err != nil {
			return n, err
		}
		if !bytes.Equal(h, e.Hash) {
			return n, &AuditBreak{e.Seq, "content does not match its hash (the event was modified)"}
		}
		prev, n = e.Hash, n+1
	}
	return n, mapErr(rows.Err())
}

// LatestAuditSeq returns the newest audit sequence number (0 if none). Every
// change made through the core layer writes an audit event, so a changed
// value means "something changed", whichever process made the change.
func (q *Queries) LatestAuditSeq(ctx context.Context) (int64, error) {
	var n int64
	err := q.q.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM audit_events`).Scan(&n)
	return n, mapErr(err)
}
