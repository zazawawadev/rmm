package postgres

// Cross-process task wake-up. When several rmm-server instances share one
// database, an operator request handled by instance A must wake a long-poll
// sitting on instance B. Postgres LISTEN/NOTIFY does that without Redis.

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Notifier decouples the server's in-process fan-out from Postgres NOTIFY.
type Notifier interface {
	// NotifyTask tells every listening server that agentID has work queued.
	NotifyTask(ctx context.Context, agentID string) error
	// Subscribe starts delivering agent IDs to onTask until ctx is cancelled.
	// The implementation is responsible for reconnecting.
	Subscribe(ctx context.Context, onTask func(agentID string))
}

const taskChannel = "rmm_task"

// PgNotifier implements Notifier over a dedicated LISTEN connection.
type PgNotifier struct {
	pool *pgxpool.Pool
	dsn  string

	mu      sync.Mutex
	started bool
}

// NewNotifier builds a notifier on an existing pool.
func NewNotifier(pool *pgxpool.Pool, dsn string) *PgNotifier {
	return &PgNotifier{pool: pool, dsn: dsn}
}

// NotifyTask publishes on the shared channel. Payload is JSON so the shape can
// grow (task id, kind) without a channel-per-agent explosion.
func (n *PgNotifier) NotifyTask(ctx context.Context, agentID string) error {
	payload, _ := json.Marshal(map[string]string{"agent_id": agentID})
	_, err := n.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, taskChannel, string(payload))
	return err
}

// Subscribe holds one connection in LISTEN mode forever.
//
// pgx delivers notifications only while a connection is idle, so the loop drains
// Conn.WaitForNotification and re-enters it. A dedicated (non-pool) connection is
// required; using the pool would starve other queries.
func (n *PgNotifier) Subscribe(ctx context.Context, onTask func(agentID string)) {
	backoff := time.Second
	for ctx.Err() == nil {
		if err := n.listenOnce(ctx, onTask); err != nil && ctx.Err() == nil {
			log.Printf("notify: listener dropped (%v), reconnecting in %s", err, backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
	}
}

func (n *PgNotifier) listenOnce(ctx context.Context, onTask func(string)) error {
	conn, err := pgx.Connect(ctx, n.dsn)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())

	if _, err := conn.Exec(ctx, "LISTEN "+taskChannel); err != nil {
		return err
	}

	// Cancel the blocking wait when the caller's context ends.
	stop := make(chan struct{})
	go func() {
		<-ctx.Done()
		_ = conn.Close(context.Background())
		close(stop)
	}()
	defer func() {
		select {
		case <-stop:
		default:
		}
	}()

	for {
		notif, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		var msg struct {
			AgentID string `json:"agent_id"`
		}
		if json.Unmarshal([]byte(notif.Payload), &msg) == nil && msg.AgentID != "" {
			onTask(msg.AgentID)
		}
	}
}

var _ Notifier = (*PgNotifier)(nil)
