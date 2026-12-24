-- icingaweb2-module-snmptraps  PostgreSQL schema
-- Apply with: psql -U icingaweb2 icingaweb2 < schema/pgsql.sql

-- -------------------------------------------------------------------------
-- Core trap table
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap (
    id              BIGSERIAL       PRIMARY KEY,
    received_at     TIMESTAMP(3)    NOT NULL,
    host_address    VARCHAR(45)     NOT NULL,
    host_name       VARCHAR(255),
    community       VARCHAR(255),
    snmp_version    SMALLINT        NOT NULL DEFAULT 2,
    trap_oid        VARCHAR(255)    NOT NULL,
    trap_name       VARCHAR(255),
    enterprise_oid  VARCHAR(255),
    generic_trap    SMALLINT,
    specific_trap   INTEGER,
    severity        VARCHAR(20)     NOT NULL DEFAULT 'info'
                    CHECK (severity IN ('debug','info','notice','warning','error','critical','alert','emergency','unknown')),
    message         TEXT,
    acknowledged    SMALLINT        NOT NULL DEFAULT 0,
    acknowledged_by VARCHAR(255),
    acknowledged_at TIMESTAMP,
    fingerprint     VARCHAR(40)     DEFAULT NULL,
    event_count     INTEGER         NOT NULL DEFAULT 1,
    last_seen_at    TIMESTAMP(3)    DEFAULT NULL,
    satellite       VARCHAR(64)     DEFAULT NULL
);
CREATE INDEX IF NOT EXISTS idx_snmptrap_received    ON snmptrap (received_at);
CREATE INDEX IF NOT EXISTS idx_snmptrap_host        ON snmptrap (host_address);
CREATE INDEX IF NOT EXISTS idx_snmptrap_host_name   ON snmptrap (host_name);
CREATE INDEX IF NOT EXISTS idx_snmptrap_oid         ON snmptrap (trap_oid);
CREATE INDEX IF NOT EXISTS idx_snmptrap_severity    ON snmptrap (severity);
CREATE INDEX IF NOT EXISTS idx_snmptrap_ack         ON snmptrap (acknowledged);
CREATE INDEX IF NOT EXISTS idx_snmptrap_fingerprint ON snmptrap (fingerprint, acknowledged);

-- -------------------------------------------------------------------------
-- Variable bindings
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_varbind (
    id          BIGSERIAL   PRIMARY KEY,
    trap_id     BIGINT      NOT NULL REFERENCES snmptrap(id) ON DELETE CASCADE,
    position    SMALLINT    NOT NULL,
    oid         VARCHAR(255) NOT NULL,
    oid_name    VARCHAR(255),
    value       TEXT,
    value_type  VARCHAR(50)
);
CREATE INDEX IF NOT EXISTS idx_varbind_trap ON snmptrap_varbind (trap_id);
CREATE INDEX IF NOT EXISTS idx_varbind_oid  ON snmptrap_varbind (oid);

-- -------------------------------------------------------------------------
-- OID overrides
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_oid_override (
    oid                 VARCHAR(255)    PRIMARY KEY,
    display_name        VARCHAR(255)    NOT NULL,
    description         TEXT,
    severity            VARCHAR(20)     CHECK (severity IN ('info','warning','critical','unknown')),
    message_template    TEXT,
    created_at          TIMESTAMP       NOT NULL,
    created_by          VARCHAR(255),
    updated_at          TIMESTAMP,
    updated_by          VARCHAR(255)
);

-- -------------------------------------------------------------------------
-- Filter rules
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_filter (
    id              SERIAL      PRIMARY KEY,
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    priority        INTEGER     NOT NULL DEFAULT 100,
    enabled         SMALLINT    NOT NULL DEFAULT 1,
    action          VARCHAR(20) NOT NULL DEFAULT 'drop'
                    CHECK (action IN ('drop','accept','set_severity','add_tag','merge')),
    action_param    VARCHAR(255),
    match_mode      VARCHAR(3)  NOT NULL DEFAULT 'all',
    conditions      JSONB       NOT NULL,
    created_at      TIMESTAMP   NOT NULL,
    created_by      VARCHAR(255),
    updated_at      TIMESTAMP,
    updated_by      VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_filter_priority ON snmptrap_filter (priority, enabled);

-- -------------------------------------------------------------------------
-- MIB registry
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_mib (
    id              SERIAL      PRIMARY KEY,
    filename        VARCHAR(255) NOT NULL UNIQUE,
    module_name     VARCHAR(255),
    description     TEXT,
    oid_count       INTEGER     DEFAULT 0,
    enabled         SMALLINT    NOT NULL DEFAULT 1,
    uploaded_at     TIMESTAMP   NOT NULL,
    uploaded_by     VARCHAR(255)
);

-- -------------------------------------------------------------------------
-- Monitor rules
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_monitor (
    id              SERIAL          PRIMARY KEY,
    name            VARCHAR(255)    NOT NULL UNIQUE,
    description     TEXT,
    host_patterns   JSONB           NOT NULL,
    trap_oid_filter VARCHAR(255),
    min_severity    VARCHAR(20)     NOT NULL DEFAULT 'info'
                    CHECK (min_severity IN ('info','warning','critical','unknown')),
    lookback_hours  SMALLINT        NOT NULL DEFAULT 24,
    only_unacked         SMALLINT        NOT NULL DEFAULT 1,
    auto_ok_after_hours  SMALLINT        NOT NULL DEFAULT 0,
    enabled              SMALLINT        NOT NULL DEFAULT 1,
    created_at      TIMESTAMP       NOT NULL,
    created_by      VARCHAR(255),
    updated_at      TIMESTAMP,
    updated_by      VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS idx_monitor_enabled ON snmptrap_monitor (enabled);

-- -------------------------------------------------------------------------
-- MIB-parsed OID map
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_oid_map (
    oid         VARCHAR(255)    PRIMARY KEY,
    name        VARCHAR(255)    NOT NULL,
    full_name   VARCHAR(512),
    description TEXT,
    mib_id      INTEGER         REFERENCES snmptrap_mib(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_oidmap_name ON snmptrap_oid_map (name);

-- Migration: value-based severity rules per OID override
ALTER TABLE snmptrap_oid_override
  ADD COLUMN IF NOT EXISTS severity_rules JSONB DEFAULT NULL;

-- Migration: deduplication and event counter (upgrade path for existing installations)
ALTER TABLE snmptrap
  ADD COLUMN IF NOT EXISTS fingerprint   VARCHAR(40) DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS event_count   INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS last_seen_at  TIMESTAMP(3) DEFAULT NULL;
CREATE INDEX IF NOT EXISTS idx_snmptrap_fingerprint ON snmptrap (fingerprint, acknowledged);

-- Migration: auto-expiry per monitoring rule
ALTER TABLE snmptrap_monitor
  ADD COLUMN IF NOT EXISTS auto_ok_after_hours SMALLINT NOT NULL DEFAULT 0;

-- -------------------------------------------------------------------------
-- Satellite registry (HTTP ingest forwarders)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_satellite (
    id              BIGSERIAL       PRIMARY KEY,
    satellite_id    VARCHAR(64)     NOT NULL,
    display_name    VARCHAR(128)    DEFAULT NULL,
    last_seen_at    TIMESTAMP(3)    DEFAULT NULL,
    last_beacon_at  TIMESTAMP(3)    DEFAULT NULL,
    last_ip         VARCHAR(45)     DEFAULT NULL,
    version         VARCHAR(32)     DEFAULT NULL,
    trap_count      BIGINT          NOT NULL DEFAULT 0,
    created_at      TIMESTAMP(3)    NOT NULL DEFAULT NOW(),
    CONSTRAINT uk_satellite_id UNIQUE (satellite_id)
);

-- Migration: extend severity CHECK for all severity levels
ALTER TABLE snmptrap
  DROP CONSTRAINT IF EXISTS snmptrap_severity_check;
ALTER TABLE snmptrap
  ADD CONSTRAINT snmptrap_severity_check
  CHECK (severity IN ('debug','info','notice','warning','error','critical','alert','emergency','unknown'));

-- Migration: satellite column on snmptrap
ALTER TABLE snmptrap
  ADD COLUMN IF NOT EXISTS satellite VARCHAR(64) DEFAULT NULL;

-- Migration: match_mode on snmptrap_filter (existing installations)
ALTER TABLE snmptrap_filter
  ADD COLUMN IF NOT EXISTS match_mode VARCHAR(3) NOT NULL DEFAULT 'all';

-- Migration: coherent event correlation — recovery trap auto-acknowledges problem traps
ALTER TABLE snmptrap_oid_override
  ADD COLUMN IF NOT EXISTS resolves_oid    VARCHAR(255) DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS resolve_varbind VARCHAR(255) DEFAULT NULL;

-- -------------------------------------------------------------------------
-- Tag table — tags attached to traps by filter rules (action=add_tag)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS snmptrap_tag (
    trap_id BIGINT NOT NULL,
    tag     VARCHAR(255) NOT NULL,
    PRIMARY KEY (trap_id, tag),
    CONSTRAINT fk_tag_trap
        FOREIGN KEY (trap_id) REFERENCES snmptrap (id) ON DELETE CASCADE
);

-- Migration: daemon-driven passive checks per monitor rule
ALTER TABLE snmptrap_monitor
  ADD COLUMN IF NOT EXISTS passive_enabled      SMALLINT      NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS passive_service      VARCHAR(255)  NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS passive_output_mode  VARCHAR(20)   NOT NULL DEFAULT 'summary',
  ADD COLUMN IF NOT EXISTS passive_max_lines    SMALLINT      NOT NULL DEFAULT 10;

ALTER TABLE snmptrap_monitor
  ADD COLUMN IF NOT EXISTS notif_enabled SMALLINT NOT NULL DEFAULT 0;
