// Package store is the persistence layer. Memory is used in tests; Postgres
// (internal/store/postgres) is the production backend (D10/D11).
package store

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	ErrTokenUsed = errors.New("token already used")
	ErrTokenCap  = errors.New("token device cap reached")
	ErrNoAgent   = errors.New("unknown agent")
	ErrNoTask    = errors.New("unknown task")
	ErrCollision = errors.New("id collision")
)

// Token is the server-side record for one issued enrollment token.
// Only the nonce hash is stored — never the token itself.
type Token struct {
	NonceHash  string
	OrgID      string
	ExpiresAt  time.Time
	MaxDevices int
}

// Agent is one enrolled endpoint.
type Agent struct {
	ID         string
	OrgID      string
	PubKey     []byte // X25519 public key
	Hostname   string
	OS         string
	Arch       string
	Version    string
	User       string // interactive user observed at last heartbeat
	PublicIP   string // egress IP observed at last heartbeat
	UptimeSec  int64
	LastSeen   time.Time
	EnrolledAt time.Time
	HeartbeatSec int
	PollSec      int
	// Alias is an operator-assigned display name (Sliver's session rename).
	// Empty means "use hostname". Tags are free-form labels for grouping.
	Alias string
	Tags  []string
}

// Task is a queued unit of work.
type Task struct {
	ID      string
	AgentID string
	Kind    string
	Payload []byte
	Created time.Time
	Done    bool
}

// Result is the outcome of a task.
//
// DataB64/DataMime carry binary payloads (screenshot JPEG, download chunk) and
// Meta carries structured extras (truncation flags, pids, job lists). They are
// separate from Stdout so text results stay greppable in the DB and in the UI.
type Result struct {
	TaskID   string
	ExitCode int
	Stdout   string
	Stderr   string
	Err      string
	DataB64  string
	DataMime string
	Meta     []byte // raw JSON object, nil when absent
	At       time.Time
}

// Store is the interface the server depends on. The HMAC key is passed
// explicitly on writes and returned on reads, never embedded in Agent, so a
// future sealed-column implementation does not change the surface.
type Store interface {
	IssueToken(ctx context.Context, t Token) error
	UseToken(ctx context.Context, tokenHash, seat string, policy Token) error

	CreateAgent(ctx context.Context, a Agent, hmacKey []byte) error
	Agent(ctx context.Context, id string) (Agent, []byte, bool)
	UpdateAgent(ctx context.Context, a Agent) error
	ListAgents(ctx context.Context, orgID string) ([]Agent, error)
	// SetAgentMeta updates only the operator-owned fields (alias, tags) so a
	// concurrent heartbeat cannot clobber them.
	SetAgentMeta(ctx context.Context, id, alias string, tags []string) error

	EnqueueTask(ctx context.Context, t Task) error
	NextTask(ctx context.Context, agentID string) (Task, bool)
	CompleteTask(ctx context.Context, id string, r Result) error
	Result(ctx context.Context, taskID string) (Result, bool)
	// ListTasks returns an agent's recent tasks newest-first with their results
	// (zero Result when not yet completed). limit<=0 means 50.
	ListTasks(ctx context.Context, agentID string, limit int) ([]TaskWithResult, error)
}

// TaskWithResult joins a queued task with its result (if any).
type TaskWithResult struct {
	Task
	Result Result
	HasResult bool
}

// Memory is a goroutine-safe in-memory Store used by tests and `-mem` mode.
type Memory struct {
	mu      sync.RWMutex
	tokens  map[string]*memToken
	agents  map[string]*memAgent
	tasks   map[string]*Task
	queue   map[string][]string
	results map[string]Result
}

type memToken struct {
	policy Token
	seats  map[string]bool
}

type memAgent struct {
	a   Agent
	key []byte
}

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{
		tokens:  map[string]*memToken{},
		agents:  map[string]*memAgent{},
		tasks:   map[string]*Task{},
		queue:   map[string][]string{},
		results: map[string]Result{},
	}
}

func (m *Memory) IssueToken(_ context.Context, t Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[t.NonceHash] = &memToken{policy: t, seats: map[string]bool{}}
	return nil
}

// UseToken consumes one seat. The seat identifies the device, so a device
// cannot reuse the same token while other devices still can (up to the cap).
func (m *Memory) UseToken(_ context.Context, hash, seat string, policy Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[hash]
	if !ok {
		t = &memToken{policy: policy, seats: map[string]bool{}}
		m.tokens[hash] = t
	}
	if t.seats[seat] {
		return ErrTokenUsed
	}
	if len(t.seats) >= t.policy.MaxDevices {
		return ErrTokenCap
	}
	t.seats[seat] = true
	return nil
}

func (m *Memory) CreateAgent(_ context.Context, a Agent, hmacKey []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.agents[a.ID]; exists {
		return ErrCollision
	}
	m.agents[a.ID] = &memAgent{a: a, key: append([]byte(nil), hmacKey...)}
	return nil
}

func (m *Memory) Agent(_ context.Context, id string) (Agent, []byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ma, ok := m.agents[id]
	if !ok {
		return Agent{}, nil, false
	}
	return ma.a, append([]byte(nil), ma.key...), true
}

func (m *Memory) UpdateAgent(_ context.Context, a Agent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ma, ok := m.agents[a.ID]
	if !ok {
		return ErrNoAgent
	}
	// Preserve operator-owned meta across heartbeat updates.
	a.Alias = ma.a.Alias
	a.Tags = ma.a.Tags
	ma.a = a
	return nil
}

func (m *Memory) SetAgentMeta(_ context.Context, id, alias string, tags []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ma, ok := m.agents[id]
	if !ok {
		return ErrNoAgent
	}
	ma.a.Alias = alias
	ma.a.Tags = append([]string(nil), tags...)
	return nil
}

func (m *Memory) ListAgents(_ context.Context, orgID string) ([]Agent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Agent, 0, len(m.agents))
	for _, ma := range m.agents {
		if orgID == "" || ma.a.OrgID == orgID {
			out = append(out, ma.a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Memory) EnqueueTask(_ context.Context, t Task) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := t
	m.tasks[t.ID] = &cp
	m.queue[t.AgentID] = append(m.queue[t.AgentID], t.ID)
	return nil
}

func (m *Memory) NextTask(_ context.Context, agentID string) (Task, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.queue[agentID]
	for i, id := range q {
		t := m.tasks[id]
		if t != nil && !t.Done {
			m.queue[agentID] = append(q[:i], q[i+1:]...)
			return *t, true
		}
	}
	m.queue[agentID] = nil
	return Task{}, false
}

func (m *Memory) CompleteTask(_ context.Context, id string, r Result) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return ErrNoTask
	}
	t.Done = true
	m.results[id] = r
	return nil
}

func (m *Memory) Result(_ context.Context, taskID string) (Result, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.results[taskID]
	return r, ok
}

func (m *Memory) ListTasks(_ context.Context, agentID string, limit int) ([]TaskWithResult, error) {
	if limit <= 0 {
		limit = 50
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TaskWithResult, 0, limit)
	var matches []*Task
	for _, t := range m.tasks {
		if t.AgentID == agentID {
			matches = append(matches, t)
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Created.After(matches[j].Created) })
	for i, t := range matches {
		if i >= limit {
			break
		}
		tw := TaskWithResult{Task: *t}
		if r, ok := m.results[t.ID]; ok {
			tw.Result = r
			tw.HasResult = true
		}
		out = append(out, tw)
	}
	return out, nil
}

var _ Store = (*Memory)(nil)
