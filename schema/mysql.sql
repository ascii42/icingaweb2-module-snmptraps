-- icingaweb2-module-snmptraps  MySQL/MariaDB schema
-- Apply with: mysql -u root icingaweb2 < schema/mysql.sql

SET NAMES utf8mb4;
SET time_zone = '+00:00';

-- -------------------------------------------------------------------------
-- Core trap table
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap` (
    `id`                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `received_at`       DATETIME(3)     NOT NULL COMMENT 'Timestamp with millisecond precision (UTC)',
    `host_address`      VARCHAR(45)     NOT NULL COMMENT 'Source IPv4 or IPv6 address',
    `host_name`         VARCHAR(255)    DEFAULT NULL COMMENT 'Resolved hostname or mapped display name',
    `community`         VARCHAR(255)    DEFAULT NULL COMMENT 'SNMPv1/v2c community (NULL for v3)',
    `snmp_version`      TINYINT         NOT NULL DEFAULT 2 COMMENT '1=v1  2=v2c  3=v3',
    `trap_oid`          VARCHAR(255)    NOT NULL COMMENT 'SNMPv2/v3 snmpTrapOID value (enterprise.generic for v1)',
    `trap_name`         VARCHAR(255)    DEFAULT NULL COMMENT 'Human-readable name resolved from MIB or override table',
    `enterprise_oid`    VARCHAR(255)    DEFAULT NULL COMMENT 'v1 enterprise OID',
    `generic_trap`      TINYINT         DEFAULT NULL COMMENT 'v1 generic trap type (0-6)',
    `specific_trap`     INT             DEFAULT NULL COMMENT 'v1 specific trap number',
    `severity`          ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown') NOT NULL DEFAULT 'info',
    `message`           TEXT            DEFAULT NULL COMMENT 'Rendered human-readable message (from template or varbinds)',
    `acknowledged`      TINYINT(1)      NOT NULL DEFAULT 0,
    `acknowledged_by`   VARCHAR(255)    DEFAULT NULL,
    `acknowledged_at`   DATETIME        DEFAULT NULL,
    `delete_pending`    TINYINT(1)      NOT NULL DEFAULT 0 COMMENT '1 = soft-deleted, daemon will hard-delete',
    `fingerprint`       VARCHAR(40)     DEFAULT NULL COMMENT 'SHA1(host_address|trap_oid) for deduplication',
    `event_count`       INT UNSIGNED    NOT NULL DEFAULT 1 COMMENT 'Incremented on duplicate while unacknowledged',
    `last_seen_at`      DATETIME(3)     DEFAULT NULL COMMENT 'Most recent receive time (updated on duplicate)',
    `satellite`         VARCHAR(64)     DEFAULT NULL COMMENT 'Satellite ID if trap was forwarded via HTTP ingest',
    PRIMARY KEY (`id`),
    INDEX `idx_received`     (`received_at`),
    INDEX `idx_host`         (`host_address`),
    INDEX `idx_host_name`    (`host_name`),
    INDEX `idx_trap_oid`     (`trap_oid`(64)),
    INDEX `idx_severity`     (`severity`),
    INDEX `idx_ack`          (`acknowledged`),
    INDEX `idx_fingerprint`  (`fingerprint`, `acknowledged`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Variable bindings (OID-value pairs carried inside each trap)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_varbind` (
    `id`            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `trap_id`       BIGINT UNSIGNED NOT NULL,
    `position`      SMALLINT        NOT NULL COMMENT 'Zero-based position in the varbind list',
    `oid`           VARCHAR(255)    NOT NULL,
    `oid_name`      VARCHAR(255)    DEFAULT NULL COMMENT 'Resolved name',
    `value`         TEXT            DEFAULT NULL,
    `value_type`    VARCHAR(50)     DEFAULT NULL COMMENT 'ASN.1 type: INTEGER, OctetString, IpAddress, etc.',
    PRIMARY KEY (`id`),
    INDEX `idx_trap`    (`trap_id`),
    INDEX `idx_oid`     (`oid`(64)),
    CONSTRAINT `fk_varbind_trap`
        FOREIGN KEY (`trap_id`) REFERENCES `snmptrap` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- OID overrides — name, severity mapping, and message template per OID
-- Managed via the MIB Management web UI.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_oid_override` (
    `oid`               VARCHAR(255)    NOT NULL COMMENT 'Exact OID (dotted decimal or .iso... prefix)',
    `display_name`      VARCHAR(255)    NOT NULL COMMENT 'Override for the auto-resolved trap name',
    `description`       TEXT            DEFAULT NULL,
    `severity`          ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown') DEFAULT NULL
                        COMMENT 'Force this severity for all traps with this OID',
    `message_template`  TEXT            DEFAULT NULL
                        COMMENT 'Jinja-style template: use {varbind[0].value}, {host_address}, etc.',
    `created_at`        DATETIME        NOT NULL,
    `created_by`        VARCHAR(255)    DEFAULT NULL,
    `updated_at`        DATETIME        DEFAULT NULL,
    `updated_by`        VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`oid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Filter rules — pre-write filters; matching traps are dropped or tagged
-- before being written to the snmptrap table.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_filter` (
    `id`            INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    `name`          VARCHAR(255)    NOT NULL,
    `description`   TEXT            DEFAULT NULL,
    `priority`      INT             NOT NULL DEFAULT 100 COMMENT 'Lower = evaluated first',
    `enabled`       TINYINT(1)      NOT NULL DEFAULT 1,
    `action`        ENUM('drop','accept','set_severity','add_tag','merge') NOT NULL DEFAULT 'drop'
                    COMMENT 'drop: discard, accept: short-circuit, merge: fold into existing host trap, set_severity/add_tag: mutate',
    `action_param`  VARCHAR(255)    DEFAULT NULL COMMENT 'severity value for set_severity or tag string for add_tag',
    `match_mode`    VARCHAR(3)      NOT NULL DEFAULT 'all' COMMENT 'all = AND, any = OR',
    `conditions`    JSON            NOT NULL
                    COMMENT 'Array of {field, operator, value} objects',
    `created_at`    DATETIME        NOT NULL,
    `created_by`    VARCHAR(255)    DEFAULT NULL,
    `updated_at`    DATETIME        DEFAULT NULL,
    `updated_by`    VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_priority` (`priority`, `enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Filter condition fields: host_address, host_name, community, snmp_version,
--   trap_oid, trap_name, severity, varbind_oid, varbind_value
-- Filter operators: eq, ne, startswith, endswith, contains, regex, lt, gt, lte, gte

-- -------------------------------------------------------------------------
-- MIB file registry — tracks uploaded MIB files
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_mib` (
    `id`            INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    `filename`      VARCHAR(255)    NOT NULL,
    `module_name`   VARCHAR(255)    DEFAULT NULL COMMENT 'MODULE-IDENTITY or first named MIB',
    `description`   TEXT            DEFAULT NULL,
    `oid_count`     INT             DEFAULT 0 COMMENT 'Number of OID entries parsed from this MIB',
    `enabled`       TINYINT(1)      NOT NULL DEFAULT 1,
    `uploaded_at`   DATETIME        NOT NULL,
    `uploaded_by`   VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_filename` (`filename`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Monitor rules — map one or more hosts/IPs to a single Icinga check
-- Used by check_snmptrap_monitor.php as a Nagios/Icinga check plugin.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_monitor` (
    `id`             INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    `name`           VARCHAR(255)    NOT NULL COMMENT 'Rule name / Icinga service hint',
    `description`    TEXT            DEFAULT NULL,
    `host_patterns`  JSON            NOT NULL
                     COMMENT 'Array of IP/hostname/CIDR patterns (OR-matched against host_address and host_name)',
    `trap_oid_filter` VARCHAR(255)   DEFAULT NULL COMMENT 'Only count traps whose OID starts with this prefix (NULL = all)',
    `min_severity`   ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown') NOT NULL DEFAULT 'info'
                     COMMENT 'Only count traps at or above this severity',
    `lookback_hours` SMALLINT UNSIGNED NOT NULL DEFAULT 24
                     COMMENT 'Look back this many hours into the trap history',
    `only_unacked`         TINYINT(1)      NOT NULL DEFAULT 1
                           COMMENT '1 = only unacknowledged traps count; 0 = all traps count',
    `auto_ok_after_hours`  SMALLINT UNSIGNED NOT NULL DEFAULT 0
                           COMMENT 'Auto-acknowledge if trap last seen more than N hours ago (0 = disabled)',
    `enabled`              TINYINT(1)      NOT NULL DEFAULT 1,
    `created_at`     DATETIME        NOT NULL,
    `created_by`     VARCHAR(255)    DEFAULT NULL,
    `updated_at`     DATETIME        DEFAULT NULL,
    `updated_by`     VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_name` (`name`),
    INDEX `idx_enabled` (`enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- MIB-parsed OID map — populated by the daemon/CLI tool from uploaded MIBs
-- Lower priority than snmptrap_oid_override.
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_oid_map` (
    `oid`           VARCHAR(255)    NOT NULL,
    `name`          VARCHAR(255)    NOT NULL COMMENT 'Short name from MIB',
    `full_name`     VARCHAR(512)    DEFAULT NULL COMMENT 'MODULE-IDENTITY::objectName',
    `description`   TEXT            DEFAULT NULL,
    `mib_id`        INT UNSIGNED    DEFAULT NULL,
    PRIMARY KEY (`oid`),
    INDEX `idx_name` (`name`),
    CONSTRAINT `fk_oidmap_mib`
        FOREIGN KEY (`mib_id`) REFERENCES `snmptrap_mib` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Migration: extend severity ENUM for existing installations
-- Safe to run multiple times (MySQL MODIFY is idempotent for ENUM changes).
-- -------------------------------------------------------------------------
ALTER TABLE `snmptrap`
  MODIFY COLUMN `severity`
    ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown')
    NOT NULL DEFAULT 'info';

ALTER TABLE `snmptrap_oid_override`
  MODIFY COLUMN `severity`
    ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown')
    DEFAULT NULL;

ALTER TABLE `snmptrap_monitor`
  MODIFY COLUMN `min_severity`
    ENUM('debug','info','notice','warning','error','critical','alert','emergency','unknown')
    NOT NULL DEFAULT 'info';

-- Migration: value-based severity rules per OID override
ALTER TABLE `snmptrap_oid_override`
  ADD COLUMN IF NOT EXISTS `severity_rules` JSON DEFAULT NULL
  COMMENT 'Ordered array of {varbind_oid, op, value, severity} threshold rules; last entry with no varbind_oid is the default';

-- Migration: deduplication and event counter (upgrade path for existing installations)
ALTER TABLE `snmptrap`
  ADD COLUMN IF NOT EXISTS `fingerprint`  VARCHAR(40)     DEFAULT NULL
      COMMENT 'SHA1(host_address|trap_oid) for deduplication',
  ADD COLUMN IF NOT EXISTS `event_count`  INT UNSIGNED    NOT NULL DEFAULT 1
      COMMENT 'Incremented on duplicate while unacknowledged',
  ADD COLUMN IF NOT EXISTS `last_seen_at` DATETIME(3)     DEFAULT NULL
      COMMENT 'Most recent receive time (updated on duplicate)';
ALTER TABLE `snmptrap`
  ADD INDEX IF NOT EXISTS `idx_fingerprint` (`fingerprint`, `acknowledged`);

-- Migration: auto-expiry per monitoring rule
ALTER TABLE `snmptrap_monitor`
  ADD COLUMN IF NOT EXISTS `auto_ok_after_hours` SMALLINT UNSIGNED NOT NULL DEFAULT 0
  COMMENT 'Auto-acknowledge if trap last seen more than N hours ago (0 = disabled)';

-- -------------------------------------------------------------------------
-- Satellite registry (HTTP ingest forwarders)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_satellite` (
    `id`            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `satellite_id`  VARCHAR(64)     NOT NULL,
    `display_name`  VARCHAR(128)    DEFAULT NULL,
    `last_seen_at`  DATETIME(3)     DEFAULT NULL COMMENT 'Last trap received from this satellite',
    `last_beacon_at` DATETIME(3)   DEFAULT NULL COMMENT 'Last heartbeat received',
    `last_ip`       VARCHAR(45)     DEFAULT NULL,
    `version`       VARCHAR(32)     DEFAULT NULL,
    `trap_count`    BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `created_at`    DATETIME(3)     NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_satellite_id` (`satellite_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Migration: satellite column on snmptrap
ALTER TABLE `snmptrap`
  ADD COLUMN IF NOT EXISTS `satellite` VARCHAR(64) DEFAULT NULL
  COMMENT 'Satellite ID if trap was forwarded via HTTP ingest';

-- Migration: coherent event correlation — recovery trap auto-acknowledges problem traps
ALTER TABLE `snmptrap_oid_override`
  ADD COLUMN IF NOT EXISTS `resolves_oid` VARCHAR(255) DEFAULT NULL
  COMMENT 'Numeric OID or trap name: when this trap arrives, auto-acknowledge matching traps with that OID',
  ADD COLUMN IF NOT EXISTS `resolve_varbind` VARCHAR(255) DEFAULT NULL
  COMMENT 'Varbind OID or oid_name that must share the same value between the recovery and problem trap';

-- -------------------------------------------------------------------------
-- Tag table — tags attached to traps by filter rules (action=add_tag)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `snmptrap_tag` (
    `trap_id` BIGINT UNSIGNED NOT NULL,
    `tag`     VARCHAR(255)   NOT NULL,
    PRIMARY KEY (`trap_id`, `tag`),
    CONSTRAINT `fk_tag_trap`
        FOREIGN KEY (`trap_id`) REFERENCES `snmptrap` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Migration: daemon-driven passive checks per monitor rule
ALTER TABLE `snmptrap_monitor`
  ADD COLUMN IF NOT EXISTS `passive_enabled`     TINYINT(1)   NOT NULL DEFAULT 0
      COMMENT 'Push passive check results to Icinga2 when traps arrive or window clears',
  ADD COLUMN IF NOT EXISTS `passive_service`     VARCHAR(255) NOT NULL DEFAULT ''
      COMMENT 'Icinga2 service object name to submit passive results to',
  ADD COLUMN IF NOT EXISTS `passive_output_mode` VARCHAR(20)  NOT NULL DEFAULT 'summary'
      COMMENT 'summary | detailed | last',
  ADD COLUMN IF NOT EXISTS `passive_max_lines`   SMALLINT     NOT NULL DEFAULT 10
      COMMENT 'Max trap lines to include in detailed output mode';

ALTER TABLE `snmptrap_monitor`
  ADD COLUMN IF NOT EXISTS `notif_enabled` TINYINT(1) NOT NULL DEFAULT 0
      COMMENT 'Push state change incidents to Icinga Notifications daemon';
