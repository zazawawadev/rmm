-- Phase 2 schema (D10/D11).
-- Idempotent: safe to run on every server start.

CREATE TABLE IF NOT EXISTS orgs (
    id          TEXT PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enrollment tokens. Only SHA256(nonce) is stored, never the token itself.
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    nonce_hash    TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    issued_at     TIMESTAMPTZ NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    max_devices   INT NOT NULL CHECK (max_devices > 0),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS enrollment_tokens_org_idx ON enrollment_tokens (org_id);

-- One row per device seat consumed by a token. PK enforces "same device cannot
-- consume the same token twice"; the count enforces max_devices.
CREATE TABLE IF NOT EXISTS token_seats (
    token_hash  TEXT NOT NULL REFERENCES enrollment_tokens(nonce_hash) ON DELETE CASCADE,
    seat        TEXT NOT NULL,
    agent_id    TEXT NOT NULL,
    used_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (token_hash, seat)
);

CREATE TABLE IF NOT EXISTS agents (
    id            TEXT PRIMARY KEY,
    org_id        TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    pub_key       BYTEA NOT NULL,
    hmac_key      BYTEA NOT NULL,          -- sealed column in production
    hostname      TEXT NOT NULL DEFAULT '',
    os            TEXT NOT NULL DEFAULT '',
    arch          TEXT NOT NULL DEFAULT '',
    version       TEXT NOT NULL DEFAULT '',
    username      TEXT NOT NULL DEFAULT '',
    public_ip     TEXT NOT NULL DEFAULT '',
    uptime_sec    BIGINT NOT NULL DEFAULT 0,
    enrolled_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    heartbeat_sec INT NOT NULL DEFAULT 30,
    poll_sec      INT NOT NULL DEFAULT 5
);
-- Heartbeat inventory fields (added for fleet visibility; ALTER form keeps
-- this idempotent for databases created before these columns existed).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS username   TEXT   NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS public_ip  TEXT   NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS uptime_sec BIGINT NOT NULL DEFAULT 0;
-- Operator-owned display fields (rename + tags); never written by heartbeat.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS alias      TEXT   NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS tags       TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS agents_org_idx ON agents (org_id);
CREATE INDEX IF NOT EXISTS agents_last_seen_idx ON agents (last_seen);

CREATE TABLE IF NOT EXISTS tasks (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    payload     BYTEA,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    claimed_at  TIMESTAMPTZ,
    done        BOOLEAN NOT NULL DEFAULT FALSE
);
-- The queue index: worker pulls the oldest unclaimed task for an agent.
CREATE INDEX IF NOT EXISTS tasks_queue_idx
    ON tasks (agent_id, created_at)
    WHERE done = FALSE;

CREATE TABLE IF NOT EXISTS task_results (
    task_id     TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    exit_code   INT NOT NULL,
    stdout      TEXT NOT NULL DEFAULT '',
    stderr      TEXT NOT NULL DEFAULT '',
    err         TEXT NOT NULL DEFAULT '',
    at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Blob + structured extras for screenshot/file-transfer/meta results. Idempotent
-- so an existing deployment upgrades in place.
ALTER TABLE task_results ADD COLUMN IF NOT EXISTS data_b64  TEXT NOT NULL DEFAULT '';
ALTER TABLE task_results ADD COLUMN IF NOT EXISTS data_mime TEXT NOT NULL DEFAULT '';
ALTER TABLE task_results ADD COLUMN IF NOT EXISTS meta      JSONB;
