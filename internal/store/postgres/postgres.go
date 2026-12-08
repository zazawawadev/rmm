// Package postgres implements store.Store on PostgreSQL (D10/D11).
//
// Concurrency model: task claiming uses FOR UPDATE SKIP LOCKED, so N server
// processes can poll the same table without blocking or double-serving.
package postgres

import (
	"context"
	_ "embed"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"rmm/internal/store"
)

//go:embed schema.sql
var schemaSQL string

// Store is the Postgres-backed implementation.
type Store struct {
	db *pgxpool.Pool
}

// Open connects, pings and applies the schema.
func Open(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 10
	cfg.MaxConnIdleTime = 5 * time.Minute
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.db.Close() }

// Pool exposes the underlying pool for the notifier.
func (s *Store) Pool() *pgxpool.Pool { return s.db }

// Ping reports DB health.
func (s *Store) Ping(ctx context.Context) error { return s.db.Ping(ctx) }

// EnsureOrg is idempotent.
func (s *Store) EnsureOrg(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO orgs (id) VALUES ($1) ON CONFLICT DO NOTHING`, id)
	return err
}

// IssueToken registers (or refreshes) a token row.
func (s *Store) IssueToken(ctx context.Context, t store.Token) error {
	if err := s.EnsureOrg(ctx, t.OrgID); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `
		INSERT INTO enrollment_tokens (nonce_hash, org_id, issued_at, expires_at, max_devices)
		VALUES ($1,$2,now(),$3,$4)
		ON CONFLICT (nonce_hash) DO UPDATE
		  SET org_id=EXCLUDED.org_id, expires_at=EXCLUDED.expires_at,
		      max_devices=EXCLUDED.max_devices`,
		t.NonceHash, t.OrgID, t.ExpiresAt, t.MaxDevices)
	return err
}

// UseToken atomically consumes one seat. Returns store.ErrTokenUsed if this
// device already used the token, store.ErrTokenCap if the cap is reached.
func (s *Store) UseToken(ctx context.Context, hash, seat string, policy store.Token) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := s.ensureOrg(ctx, tx, policy.OrgID); err != nil {
		return err
	}
	// Adopt policy on first presentation (tokens are self-verifying).
	if _, err := tx.Exec(ctx, `
		INSERT INTO enrollment_tokens (nonce_hash, org_id, issued_at, expires_at, max_devices)
		VALUES ($1,$2,now(),$3,$4) ON CONFLICT DO NOTHING`,
		hash, policy.OrgID, policy.ExpiresAt, policy.MaxDevices); err != nil {
		return err
	}

	// Lock the token row FOR UPDATE so concurrent enrolls serialise here. Without
	// this, two transactions can both read count=N (< cap) and both insert,
	// breaching the device cap by the number of concurrent racers.
	var maxDevices int
	if err := tx.QueryRow(ctx,
		`SELECT max_devices FROM enrollment_tokens WHERE nonce_hash=$1 FOR UPDATE`,
		hash).Scan(&maxDevices); err != nil {
		return err
	}
	var used int
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM token_seats WHERE token_hash=$1`, hash).Scan(&used); err != nil {
		return err
	}
	if used >= maxDevices {
		return store.ErrTokenCap
	}

	var agentID string
	err = tx.QueryRow(ctx, `
		INSERT INTO token_seats (token_hash, seat, agent_id) VALUES ($1,$2,'')
		ON CONFLICT (token_hash, seat) DO NOTHING
		RETURNING agent_id`, hash, seat).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrTokenUsed
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// agentCols is the shared column list for agent SELECTs. Order matches the
// scan targets in Agent and ListAgents.
const agentCols = `id, org_id, pub_key, hmac_key, hostname, os, arch, version,
                 username, public_ip, uptime_sec,
                 enrolled_at, last_seen, heartbeat_sec, poll_sec,
                 coalesce(alias,''), coalesce(tags,'{}')`

// rowScanner is satisfied by both pgx.Row (QueryRow) and pgx.Rows (Query).
type rowScanner interface{ Scan(dest ...any) error }

// scanAgent scans one row produced by agentCols. key may be nil when the
// caller does not need the HMAC key.
func scanAgent(rows rowScanner, a *store.Agent, key *[]byte) error {
	return rows.Scan(
		&a.ID, &a.OrgID, &a.PubKey, key, &a.Hostname, &a.OS, &a.Arch, &a.Version,
		&a.User, &a.PublicIP, &a.UptimeSec,
		&a.EnrolledAt, &a.LastSeen, &a.HeartbeatSec, &a.PollSec,
		&a.Alias, &a.Tags)
}

// CreateAgent inserts an agent (the caller generates the ID).
func (s *Store) CreateAgent(ctx context.Context, a store.Agent, hmacKey []byte) error {
	_, err := s.db.Exec(ctx, `
		INSERT INTO agents (id, org_id, pub_key, hmac_key, hostname, os, arch, version,
		                    username, public_ip, uptime_sec,
		                    enrolled_at, last_seen, heartbeat_sec, poll_sec)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now(),$12,$13)`,
		a.ID, a.OrgID, a.PubKey, hmacKey, a.Hostname, a.OS, a.Arch, a.Version,
		a.User, a.PublicIP, a.UptimeSec,
		a.HeartbeatSec, a.PollSec)
	return mapErr(err)
}

// Agent loads one agent including its HMAC key.
func (s *Store) Agent(ctx context.Context, id string) (store.Agent, []byte, bool) {
	var a store.Agent
	var key []byte
	err := scanAgent(s.db.QueryRow(ctx,
		`SELECT `+agentCols+` FROM agents WHERE id=$1`, id), &a, &key)
	if err != nil {
		return store.Agent{}, nil, false
	}
	return a, key, true
}

// ListAgents returns every agent in an org ("" = all orgs), newest first.
func (s *Store) ListAgents(ctx context.Context, orgID string) ([]store.Agent, error) {
	q := `SELECT ` + agentCols + ` FROM agents`
	var args []any
	if orgID != "" {
		q += ` WHERE org_id=$1`
		args = append(args, orgID)
	}
	q += ` ORDER BY last_seen DESC`
	rows, err := s.db.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Agent{}
	for rows.Next() {
		var a store.Agent
		var key []byte
		if err := scanAgent(rows, &a, &key); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAgent refreshes inventory. Alias and tags are operator-owned and
// deliberately NOT written here, so a heartbeat cannot clobber a rename.
func (s *Store) UpdateAgent(ctx context.Context, a store.Agent) error {
	_, err := s.db.Exec(ctx, `
		UPDATE agents SET hostname=$2, os=$3, arch=$4, version=$5,
		                 username=$6, public_ip=$7, uptime_sec=$8, last_seen=now()
		 WHERE id=$1`,
		a.ID, a.Hostname, a.OS, a.Arch, a.Version, a.User, a.PublicIP, a.UptimeSec)
	return err
}

// SetAgentMeta updates the operator-owned alias and tags.
func (s *Store) SetAgentMeta(ctx context.Context, id, alias string, tags []string) error {
	if tags == nil {
		tags = []string{}
	}
	ct, err := s.db.Exec(ctx,
		`UPDATE agents SET alias=$2, tags=$3 WHERE id=$1`, id, alias, tags)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return store.ErrNoAgent
	}
	return nil
}

// EnqueueTask inserts a queued task.
func (s *Store) EnqueueTask(ctx context.Context, t store.Task) error {
	_, err := s.db.Exec(ctx,
		`INSERT INTO tasks (id, agent_id, kind, payload) VALUES ($1,$2,$3,$4)`,
		t.ID, t.AgentID, t.Kind, t.Payload)
	return err
}

// NextTask claims the oldest task with SKIP LOCKED — safe across N workers.
func (s *Store) NextTask(ctx context.Context, agentID string) (store.Task, bool) {
	var t store.Task
	err := s.db.QueryRow(ctx, `
		UPDATE tasks SET claimed_at=now()
		 WHERE id = (
		   SELECT id FROM tasks
		    WHERE agent_id=$1 AND done=FALSE AND claimed_at IS NULL
		    ORDER BY created_at
		    FOR UPDATE SKIP LOCKED
		    LIMIT 1)
		RETURNING id, agent_id, kind, payload, created_at`, agentID).Scan(
		&t.ID, &t.AgentID, &t.Kind, &t.Payload, &t.Created)
	if err != nil {
		return store.Task{}, false
	}
	return t, true
}

// CompleteTask stores the result and marks the task done.
func (s *Store) CompleteTask(ctx context.Context, id string, r store.Result) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	ct, err := tx.Exec(ctx, `UPDATE tasks SET done=TRUE WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return store.ErrNoTask
	}
	var meta any
	if len(r.Meta) > 0 {
		meta = string(r.Meta)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO task_results (task_id, exit_code, stdout, stderr, err, data_b64, data_mime, meta)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
		ON CONFLICT (task_id) DO UPDATE SET
		  exit_code=EXCLUDED.exit_code, stdout=EXCLUDED.stdout,
		  stderr=EXCLUDED.stderr, err=EXCLUDED.err,
		  data_b64=EXCLUDED.data_b64, data_mime=EXCLUDED.data_mime,
		  meta=EXCLUDED.meta, at=now()`,
		id, r.ExitCode, r.Stdout, r.Stderr, r.Err, r.DataB64, r.DataMime, meta); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Result loads a stored result.
func (s *Store) Result(ctx context.Context, taskID string) (store.Result, bool) {
	var r store.Result
	var meta *string
	err := s.db.QueryRow(ctx, `
		SELECT task_id, exit_code, stdout, stderr, err,
		       coalesce(data_b64,''), coalesce(data_mime,''), meta::text, at
		  FROM task_results WHERE task_id=$1`, taskID).Scan(
		&r.TaskID, &r.ExitCode, &r.Stdout, &r.Stderr, &r.Err,
		&r.DataB64, &r.DataMime, &meta, &r.At)
	if err != nil {
		return store.Result{}, false
	}
	if meta != nil {
		r.Meta = []byte(*meta)
	}
	return r, true
}

// ListTasks returns the agent's recent tasks joined with their results,
// newest-first. Used by the console task-history view.
func (s *Store) ListTasks(ctx context.Context, agentID string, limit int) ([]store.TaskWithResult, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(ctx, `
		SELECT t.id, t.agent_id, t.kind, t.created_at, t.done,
		       coalesce(r.exit_code,0), coalesce(r.stdout,''), coalesce(r.stderr,''),
		       coalesce(r.err,''), coalesce(r.data_b64,''), coalesce(r.data_mime,''),
		       r.at, (r.task_id IS NOT NULL)
		  FROM tasks t
		  LEFT JOIN task_results r ON r.task_id = t.id
		 WHERE t.agent_id = $1
		 ORDER BY t.created_at DESC
		 LIMIT $2`, agentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.TaskWithResult
	for rows.Next() {
		var tw store.TaskWithResult
		var at *time.Time
		if err := rows.Scan(&tw.ID, &tw.AgentID, &tw.Kind, &tw.Created, &tw.Done,
			&tw.Result.ExitCode, &tw.Result.Stdout, &tw.Result.Stderr, &tw.Result.Err,
			&tw.Result.DataB64, &tw.Result.DataMime, &at, &tw.HasResult); err != nil {
			return nil, err
		}
		tw.Result.TaskID = tw.ID
		if at != nil {
			tw.Result.At = *at
		}
		out = append(out, tw)
	}
	return out, rows.Err()
}

func (s *Store) ensureOrg(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `INSERT INTO orgs (id) VALUES ($1) ON CONFLICT DO NOTHING`, id)
	return err
}

// mapErr translates driver-specific errors into the store's sentinel errors so
// every backend obeys the same contract.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return store.ErrCollision
	}
	return err
}
