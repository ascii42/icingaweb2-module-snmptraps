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
                    CHECK (severity IN ('info','warning','critical','unknown')),
    message         TEXT,
    acknowledged    SMALLINT        NOT NULL DEFAULT 0,
    acknowledged_by VARCHAR(255),
    acknowledged_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_snmptrap_received    ON snmptrap (received_at);
CREATE INDEX IF NOT EXISTS idx_snmptrap_host        ON snmptrap (host_address);
CREATE INDEX IF NOT EXISTS idx_snmptrap_host_name   ON snmptrap (host_name);
CREATE INDEX IF NOT EXISTS idx_snmptrap_oid         ON snmptrap (trap_oid);
CREATE INDEX IF NOT EXISTS idx_snmptrap_severity    ON snmptrap (severity);
CREATE INDEX IF NOT EXISTS idx_snmptrap_ack         ON snmptrap (acknowledged);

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
                    CHECK (action IN ('drop','accept','set_severity','add_tag')),
    action_param    VARCHAR(255),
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
    only_unacked    SMALLINT        NOT NULL DEFAULT 1,
    enabled         SMALLINT        NOT NULL DEFAULT 1,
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
