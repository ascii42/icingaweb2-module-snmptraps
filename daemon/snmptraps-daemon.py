#!/usr/bin/env python3
"""
snmptraps-daemon
SNMP Trap Receiver Daemon for icingaweb2-module-snmptraps

Receives SNMPv1 / v2c / v3 traps on UDP port 162 (configurable),
applies pre-write filter rules from the database, translates OIDs
using the MIB override table and uploaded MIB files, and writes
processed traps to MySQL or PostgreSQL.

Requirements:
    pysnmp-lextudio  (Python 3.12+ compatible, asyncio-based)
    pymysql          (for MySQL/MariaDB)
    psycopg2         (for PostgreSQL)
    Install venv: python3 -m venv /usr/lib/snmptraps-venv
                  /usr/lib/snmptraps-venv/bin/pip install pysnmp-lextudio pymysql

Usage:
    sudo python3 snmptraps-daemon.py --config /etc/icingaweb2/modules/snmptraps/daemon.conf
    sudo python3 snmptraps-daemon.py --config ... --foreground
"""

import sys
import os
import asyncio
import signal
import logging
import logging.handlers
import configparser
import threading
import queue
import json
import re
import socket
import time
import argparse
import pwd
import grp
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple

# ---------------------------------------------------------------------------
# Optional dependencies — checked at startup
# ---------------------------------------------------------------------------
try:
    from pysnmp.entity import engine as snmp_engine_mod, config as snmp_config_mod
    from pysnmp.carrier.asyncio.dgram import udp as snmp_udp
    from pysnmp.entity.rfc3413 import ntfrcv
    from pysnmp.proto.api import v2c as snmp_v2c
    from pysnmp.proto.secmod import rfc2576 as snmp_secmod_rfc2576
    from pysnmp.proto import error as snmp_proto_error
    HAS_PYSNMP = True
except ImportError:
    HAS_PYSNMP = False

# MySQL: try three common backends in order of preference.
# Gentoo: emerge dev-python/pymysql  or  emerge dev-python/mysql-connector-python
# Debian: apt install python3-pymysql  or  apt install python3-mysql.connector
_MYSQL_BACKEND = None
try:
    import pymysql
    import pymysql.cursors
    _MYSQL_BACKEND = 'pymysql'
except ImportError:
    pass

if _MYSQL_BACKEND is None:
    try:
        import mysql.connector
        import mysql.connector.cursor
        _MYSQL_BACKEND = 'connector'
    except ImportError:
        pass

if _MYSQL_BACKEND is None:
    try:
        import MySQLdb
        import MySQLdb.cursors
        _MYSQL_BACKEND = 'mysqldb'
    except ImportError:
        pass

HAS_MYSQL = _MYSQL_BACKEND is not None

try:
    import psycopg2
    import psycopg2.extras
    HAS_PGSQL = True
except ImportError:
    HAS_PGSQL = False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger('snmptraps-daemon')


def setup_logging(log_file: Optional[str], log_level: str, foreground: bool) -> None:
    level = getattr(logging, log_level.upper(), logging.INFO)
    fmt = logging.Formatter('%(asctime)s %(levelname)-8s [%(threadName)s] %(message)s',
                            datefmt='%Y-%m-%d %H:%M:%S')
    logger.setLevel(level)
    if foreground or not log_file:
        handler = logging.StreamHandler(sys.stdout)
    else:
        handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=20 * 1024 * 1024, backupCount=5)
    handler.setFormatter(fmt)
    logger.addHandler(handler)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DEFAULT_CONFIG = {
    'daemon': {
        'listen_address': '0.0.0.0',
        'listen_port': '162',
        'listen_ipv6': '0',
        'pid_file': '/var/run/snmptraps-daemon.pid',
        'log_file': '/var/log/icingaweb2/snmptraps-daemon.log',
        'log_level': 'INFO',
        'user': 'icinga',
        'group': 'icinga',
        'mib_dir': '/etc/icingaweb2/modules/snmptraps/mibs',
        'worker_threads': '4',
        'filter_reload_interval': '60',
        'resolve_hostnames': '0',
    },
    'database': {
        'type': 'mysql',
        'host': 'localhost',
        'port': '3306',
        'dbname': 'icingaweb2',
        'username': 'icingaweb2',
        'password': '',
        'socket': '',
        'charset': 'utf8mb4',
    },
    'snmpv3': {},
}


def load_config(path: str) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser()
    for section, values in DEFAULT_CONFIG.items():
        if not cfg.has_section(section):
            cfg.add_section(section)
        for key, val in values.items():
            cfg.set(section, key, val)
    cfg.read(path)
    return cfg


# ---------------------------------------------------------------------------
# Database connection pool (simple per-thread connections)
# ---------------------------------------------------------------------------
class Database:
    def __init__(self, cfg: configparser.ConfigParser) -> None:
        self.cfg = cfg
        self._local = threading.local()

    def _connect(self):
        db_type = self.cfg.get('database', 'type').lower()
        host = self.cfg.get('database', 'host')
        port = self.cfg.getint('database', 'port', fallback=3306)
        dbname = self.cfg.get('database', 'dbname')
        user = self.cfg.get('database', 'username')
        password = self.cfg.get('database', 'password')
        socket_path = self.cfg.get('database', 'socket', fallback='')

        if db_type in ('mysql', 'mariadb'):
            if not HAS_MYSQL:
                raise RuntimeError(
                    'No MySQL backend found. Install one of: '
                    'dev-python/pymysql, dev-python/mysql-connector-python, '
                    'dev-python/mysqlclient  (emerge / apt install python3-pymysql)')
            if _MYSQL_BACKEND == 'pymysql':
                kwargs: Dict[str, Any] = {
                    'database': dbname, 'user': user, 'password': password,
                    'charset': 'utf8mb4',
                    'cursorclass': pymysql.cursors.DictCursor,
                    'autocommit': False,
                }
                if socket_path:
                    kwargs['unix_socket'] = socket_path
                else:
                    kwargs['host'] = host
                    kwargs['port'] = port
                conn = pymysql.connect(**kwargs)
            elif _MYSQL_BACKEND == 'connector':
                kwargs = {
                    'database': dbname, 'user': user, 'password': password,
                    'charset': 'utf8mb4', 'autocommit': False,
                }
                if socket_path:
                    kwargs['unix_socket'] = socket_path
                else:
                    kwargs['host'] = host
                    kwargs['port'] = port
                conn = mysql.connector.connect(**kwargs)
            else:  # mysqldb
                kwargs = {
                    'database': dbname, 'user': user, 'passwd': password,
                    'charset': 'utf8mb4',
                    'cursorclass': MySQLdb.cursors.DictCursor,
                }
                if socket_path:
                    kwargs['unix_socket'] = socket_path
                else:
                    kwargs['host'] = host
                    kwargs['port'] = port
                conn = MySQLdb.connect(**kwargs)
                conn.autocommit(False)
        elif db_type in ('pgsql', 'postgresql'):
            if not HAS_PGSQL:
                raise RuntimeError('psycopg2 is not installed (emerge dev-python/psycopg / apt python3-psycopg2)')
            dsn_parts = [f"dbname={dbname} user={user}"]
            if password:
                dsn_parts.append(f"password={password}")
            if socket_path:
                dsn_parts.append(f"host={socket_path}")
            else:
                dsn_parts.append(f"host={host} port={port}")
            conn = psycopg2.connect(' '.join(dsn_parts))
            conn.autocommit = False
        else:
            raise ValueError(f"Unsupported database type: {db_type}")
        return conn

    def _ping(self, conn):
        """Test liveness; reconnect for pymysql, probe for others."""
        if _MYSQL_BACKEND == 'pymysql':
            conn.ping()
        elif _MYSQL_BACKEND == 'connector':
            conn.ping(attempts=1, delay=0)
        else:
            conn.cursor().execute('SELECT 1')

    def get_connection(self):
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = self._connect()
        else:
            try:
                self._ping(self._local.conn)
            except Exception:
                try:
                    self._local.conn.close()
                except Exception:
                    pass
                self._local.conn = self._connect()
        return self._local.conn

    def _cursor(self, conn):
        """Return a dict-row cursor regardless of MySQL backend."""
        db_type = self.cfg.get('database', 'type').lower()
        if db_type in ('mysql', 'mariadb'):
            if _MYSQL_BACKEND == 'connector':
                return conn.cursor(dictionary=True)
            # pymysql and MySQLdb: DictCursor already set at connect time
        return conn.cursor()

    def execute(self, sql: str, params=None):
        conn = self.get_connection()
        try:
            cur = self._cursor(conn)
            cur.execute(sql, params or ())
            conn.commit()
            return cur
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise

    def fetchall(self, sql: str, params=None) -> List[Dict]:
        conn = self.get_connection()
        cur = self._cursor(conn)
        cur.execute(sql, params or ())
        return cur.fetchall()

    def fetchone(self, sql: str, params=None) -> Optional[Dict]:
        conn = self.get_connection()
        cur = self._cursor(conn)
        cur.execute(sql, params or ())
        return cur.fetchone()


# ---------------------------------------------------------------------------
# OID resolver — checks DB overrides first, then MIB map, then returns raw OID
# ---------------------------------------------------------------------------
class OidResolver:
    def __init__(self, db: Database) -> None:
        self.db = db
        self._override_cache: Dict[str, Dict] = {}
        self._map_cache: Dict[str, str] = {}
        self._cache_lock = threading.Lock()
        self._last_reload = 0.0
        self._reload_interval = 300.0

    def _reload_if_stale(self) -> None:
        now = time.monotonic()
        if now - self._last_reload < self._reload_interval:
            return
        with self._cache_lock:
            if now - self._last_reload < self._reload_interval:
                return
            try:
                rows = self.db.fetchall(
                    'SELECT oid, display_name, severity, message_template '
                    'FROM snmptrap_oid_override')
                overrides = {}
                for row in rows:
                    overrides[row['oid']] = row
                rows = self.db.fetchall('SELECT oid, name FROM snmptrap_oid_map')
                oid_map = {}
                for row in rows:
                    oid_map[row['oid']] = row['name']
                self._override_cache = overrides
                self._map_cache = oid_map
                self._last_reload = now
                logger.debug('OID cache reloaded: %d overrides, %d MIB entries',
                             len(overrides), len(oid_map))
            except Exception as e:
                logger.warning('OID cache reload failed: %s', e)

    def resolve(self, oid: str) -> Tuple[str, Optional[str], Optional[str]]:
        """Return (display_name, severity_override, message_template)."""
        self._reload_if_stale()
        # Exact match in override table
        entry = self._override_cache.get(oid)
        if entry:
            return (entry['display_name'],
                    entry.get('severity'),
                    entry.get('message_template'))
        # MIB map
        name = self._map_cache.get(oid)
        if name:
            return name, None, None
        # Strip trailing .0 for notification OIDs
        base_oid = oid.rstrip('.0') if oid.endswith('.0') else oid
        if base_oid != oid:
            entry = self._override_cache.get(base_oid)
            if entry:
                return (entry['display_name'],
                        entry.get('severity'),
                        entry.get('message_template'))
            name = self._map_cache.get(base_oid)
            if name:
                return name, None, None
        return oid, None, None


# ---------------------------------------------------------------------------
# Filter engine — evaluates pre-write rules from the database
# ---------------------------------------------------------------------------
class FilterEngine:
    # Supported fields and their sources in the trap dict
    FIELDS = frozenset([
        'host_address', 'host_name', 'community', 'snmp_version',
        'trap_oid', 'trap_name', 'severity', 'varbind_oid', 'varbind_value',
    ])

    def __init__(self, db: Database) -> None:
        self.db = db
        self._rules: List[Dict] = []
        self._lock = threading.Lock()
        self._last_reload = 0.0

    def reload(self) -> None:
        try:
            rows = self.db.fetchall(
                'SELECT id, name, priority, action, action_param, conditions, match_mode '
                'FROM snmptrap_filter '
                'WHERE enabled = 1 ORDER BY priority ASC, id ASC')
            rules = []
            for row in rows:
                try:
                    conds = row['conditions']
                    if isinstance(conds, str):
                        conds = json.loads(conds)
                    rules.append({
                        'id': row['id'],
                        'name': row['name'],
                        'action': row['action'],
                        'action_param': row.get('action_param'),
                        'conditions': conds,
                        'match_mode': row.get('match_mode', 'all'),
                    })
                except (json.JSONDecodeError, KeyError) as e:
                    logger.warning('Invalid filter rule %s: %s', row.get('id'), e)
            with self._lock:
                self._rules = rules
                self._last_reload = time.monotonic()
            logger.debug('Filter rules reloaded: %d rules', len(rules))
        except Exception as e:
            logger.warning('Filter reload failed: %s', e)

    def reload_if_stale(self, interval: float = 10.0) -> None:
        if time.monotonic() - self._last_reload > interval:
            self.reload()

    @staticmethod
    def _match_condition(cond: Dict, trap: Dict) -> bool:
        field = cond.get('field', '')
        op = cond.get('operator', 'eq')
        expected = str(cond.get('value', ''))

        # Varbind fields: check if any varbind matches
        if field == 'varbind_oid':
            varbinds = trap.get('varbinds', [])
            actual_values = [str(v.get('oid', '')) for v in varbinds]
        elif field == 'varbind_value':
            varbinds = trap.get('varbinds', [])
            actual_values = [str(v.get('value', '')) for v in varbinds]
        else:
            val = trap.get(field, '')
            actual_values = [str(val) if val is not None else '']

        def _test(actual: str) -> bool:
            if op == 'eq':     return actual == expected
            if op == 'ne':     return actual != expected
            if op == 'contains':     return expected in actual
            if op == 'startswith':   return actual.startswith(expected)
            if op == 'endswith':     return actual.endswith(expected)
            if op == 'regex':
                try:
                    return bool(re.search(expected, actual))
                except re.error:
                    return False
            if op in ('lt', 'gt', 'lte', 'gte'):
                try:
                    a, e = float(actual), float(expected)
                    return {'lt': a < e, 'gt': a > e, 'lte': a <= e, 'gte': a >= e}[op]
                except (ValueError, TypeError):
                    return False
            return False

        return any(_test(v) for v in actual_values)

    def apply(self, trap: Dict) -> Optional[Dict]:
        """
        Apply filter rules to a trap dict.
        Returns the (possibly mutated) trap dict, or None if the trap should be dropped.
        """
        with self._lock:
            rules = list(self._rules)

        for rule in rules:
            conditions = rule.get('conditions', [])
            if not conditions:
                continue
            match_fn = any if rule.get('match_mode', 'all') == 'any' else all
            if match_fn(self._match_condition(c, trap) for c in conditions):
                action = rule['action']
                param = rule.get('action_param')
                logger.debug('Rule "%s" matched trap from %s (action=%s)',
                             rule['name'], trap.get('host_address'), action)
                if action == 'drop':
                    return None
                elif action == 'accept':
                    return trap
                elif action == 'set_severity' and param:
                    trap = dict(trap)
                    trap['severity'] = param
                elif action == 'add_tag' and param:
                    trap = dict(trap)
                    tags = trap.get('tags', [])
                    trap['tags'] = tags + [param]
        return trap


# ---------------------------------------------------------------------------
# Trap writer — inserts a processed trap into the database
# ---------------------------------------------------------------------------
class TrapWriter:
    def __init__(self, db: Database) -> None:
        self.db = db

    def write(self, trap: Dict) -> Optional[int]:
        try:
            sql_trap = (
                'INSERT INTO snmptrap '
                '(received_at, host_address, host_name, community, snmp_version, '
                ' trap_oid, trap_name, enterprise_oid, generic_trap, specific_trap, '
                ' severity, message) '
                'VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)'
            )
            conn = self.db.get_connection()
            with conn.cursor() as cur:
                cur.execute(sql_trap, (
                    trap.get('received_at'),
                    trap.get('host_address'),
                    trap.get('host_name'),
                    trap.get('community'),
                    trap.get('snmp_version', 2),
                    trap.get('trap_oid'),
                    trap.get('trap_name'),
                    trap.get('enterprise_oid'),
                    trap.get('generic_trap'),
                    trap.get('specific_trap'),
                    trap.get('severity', 'info'),
                    trap.get('message'),
                ))
                # Retrieve last inserted id (MySQL vs PostgreSQL)
                db_type = self.db.cfg.get('database', 'type').lower()
                if db_type in ('mysql', 'mariadb'):
                    trap_id = cur.lastrowid
                else:
                    cur.execute('SELECT lastval()')
                    row = cur.fetchone()
                    trap_id = row[0] if row else None

                # Insert varbinds
                for pos, vb in enumerate(trap.get('varbinds', [])):
                    cur.execute(
                        'INSERT INTO snmptrap_varbind '
                        '(trap_id, position, oid, oid_name, value, value_type) '
                        'VALUES (%s,%s,%s,%s,%s,%s)',
                        (trap_id, pos,
                         vb.get('oid'), vb.get('oid_name'),
                         vb.get('value'), vb.get('value_type')),
                    )
                conn.commit()
            return trap_id
        except Exception as e:
            try:
                conn.rollback()
            except Exception:
                pass
            logger.error('DB write failed: %s', e)
            return None


# ---------------------------------------------------------------------------
# Trap processor — the per-trap pipeline
# ---------------------------------------------------------------------------
class TrapProcessor:
    def __init__(self, db: Database, resolver: OidResolver,
                 filters: FilterEngine, writer: TrapWriter,
                 resolve_hostnames: bool) -> None:
        self.db = db
        self.resolver = resolver
        self.filters = filters
        self.writer = writer
        self.resolve_hostnames = resolve_hostnames

    def _resolve_hostname(self, ip: str) -> Optional[str]:
        if not self.resolve_hostnames:
            return None
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return None

    def _render_message(self, trap: Dict, template: Optional[str]) -> str:
        if not template:
            varbinds = trap.get('varbinds', [])
            if varbinds:
                parts = [f"{v.get('oid_name') or v.get('oid')}: {v.get('value')}"
                         for v in varbinds[:5]]
                suffix = '...' if len(varbinds) > 5 else ''
                return '; '.join(parts) + suffix
            return trap.get('trap_name') or trap.get('trap_oid', '')

        try:
            msg = template
            msg = msg.replace('{host_address}', trap.get('host_address', ''))
            msg = msg.replace('{host_name}', trap.get('host_name') or trap.get('host_address', ''))
            msg = msg.replace('{trap_name}', trap.get('trap_name') or trap.get('trap_oid', ''))
            varbinds = trap.get('varbinds', [])
            for i, vb in enumerate(varbinds):
                msg = msg.replace(f'{{varbind[{i}].value}}', str(vb.get('value', '')))
                msg = msg.replace(f'{{varbind[{i}].name}}', str(vb.get('oid_name') or vb.get('oid', '')))
            return msg
        except Exception:
            return trap.get('trap_name') or trap.get('trap_oid', '')

    def process(self, raw: Dict) -> None:
        """Full pipeline: resolve -> filter -> render -> write."""
        # Resolve OID name, severity override, message template
        oid = raw.get('trap_oid', '')
        trap_name, sev_override, msg_tmpl = self.resolver.resolve(oid)

        # Resolve hostname
        host_ip = raw.get('host_address', '')
        host_name = self._resolve_hostname(host_ip)

        # Resolve varbind OID names
        varbinds = []
        for vb in raw.get('varbinds', []):
            vb_oid = vb.get('oid', '')
            vb_name, _, _ = self.resolver.resolve(vb_oid)
            varbinds.append({**vb, 'oid_name': vb_name})

        severity = sev_override or raw.get('severity', 'info')

        trap = {
            'received_at':   raw.get('received_at'),
            'host_address':  host_ip,
            'host_name':     host_name,
            'community':     raw.get('community'),
            'snmp_version':  raw.get('snmp_version', 2),
            'trap_oid':      oid,
            'trap_name':     trap_name,
            'enterprise_oid': raw.get('enterprise_oid'),
            'generic_trap':  raw.get('generic_trap'),
            'specific_trap': raw.get('specific_trap'),
            'severity':      severity,
            'varbinds':      varbinds,
        }

        # Reload filters periodically
        self.filters.reload_if_stale()

        # Apply filter rules
        trap = self.filters.apply(trap)
        if trap is None:
            logger.debug('Trap from %s (OID %s) dropped by filter', host_ip, oid)
            return

        # Build human-readable message
        trap['message'] = self._render_message(trap, msg_tmpl)

        # Write to database
        trap_id = self.writer.write(trap)
        if trap_id:
            logger.info('Trap #%d stored: %s from %s (severity=%s)',
                        trap_id, trap.get('trap_name') or oid, host_ip,
                        trap.get('severity'))


# ---------------------------------------------------------------------------
# SNMP trap receiver (pysnmp-based, supports v1/v2c/v3)
# ---------------------------------------------------------------------------
class SnmpTrapReceiver:
    def __init__(self, cfg: configparser.ConfigParser, processor: TrapProcessor) -> None:
        self.cfg = cfg
        self.processor = processor
        self._snmp_engine = None
        self._running = False

    def _build_engine(self):
        from pysnmp.entity import engine as snmp_eng, config as snmp_cfg
        from pysnmp.carrier.asyncio.dgram import udp as snmp_udp
        from pysnmp.entity.rfc3413 import ntfrcv as snmp_ntfrcv

        snmpEngine = snmp_eng.SnmpEngine()

        # pysnmp 6.x requires exact community string matching. Monkey-patch
        # the security model to auto-register unknown communities on first
        # receipt so the daemon accepts traps from any community string.
        # Shared state: community and SNMP version captured per incoming message.
        # processIncomingMsg fires synchronously before the notification callback,
        # so reading _rx_state inside the callback is always safe (asyncio = single
        # thread, no interleaving between the two calls for the same datagram).
        _rx_state: Dict[str, Any] = {}

        _orig_proc = snmp_secmod_rfc2576.SnmpV1SecurityModel.processIncomingMsg

        def _accept_any_community(self, snmpEngine, messageProcessingModel,
                                   maxMessageSize, securityParameters,
                                   securityModel, securityLevel, wholeMsg, msg):
            # In pysnmp-lextudio 6.x, securityParameters is a tuple:
            #   (OctetString community, (transportDomain, transportAddress))
            # For SNMPv1/v2c the community is the first element.
            try:
                comm_obj = securityParameters[0] if isinstance(securityParameters, tuple) \
                           else securityParameters
                if hasattr(comm_obj, 'prettyPrint'):
                    comm = comm_obj.prettyPrint()
                else:
                    comm = bytes(comm_obj).decode('utf-8', 'replace')
                _rx_state['community'] = comm or None
                # messageProcessingModel: 0 = SNMPv1, 1 = SNMPv2c
                _rx_state['snmp_ver'] = 1 if messageProcessingModel == 0 else 2
            except Exception:
                _rx_state['community'] = None

            try:
                return _orig_proc(self, snmpEngine, messageProcessingModel,
                                  maxMessageSize, securityParameters,
                                  securityModel, securityLevel, wholeMsg, msg)
            except snmp_proto_error.StatusInformation as exc:
                comm_obj = exc.get('communityName')
                if comm_obj is None:
                    raise
                comm = bytes(comm_obj).decode('utf-8', 'replace')
                sec_name = 'dyn-' + comm[:32]
                try:
                    snmp_cfg.addV1System(snmpEngine, sec_name, comm)
                    snmp_cfg.addVacmUser(snmpEngine, messageProcessingModel,
                                         sec_name, 'noAuthNoPriv',
                                         (1, 3, 6), (1, 3, 6))
                except Exception:
                    pass
                return _orig_proc(self, snmpEngine, messageProcessingModel,
                                  maxMessageSize, securityParameters,
                                  securityModel, securityLevel, wholeMsg, msg)

        snmp_secmod_rfc2576.SnmpV1SecurityModel.processIncomingMsg = _accept_any_community

        host = self.cfg.get('daemon', 'listen_address')
        port = self.cfg.getint('daemon', 'listen_port')

        # IPv4 transport
        snmp_cfg.addTransport(
            snmpEngine,
            snmp_udp.domainName,
            snmp_udp.UdpAsyncioTransport().openServerMode((host, port))
        )
        logger.info('Listening for SNMP traps on %s:%d/udp', host, port)

        # Seed with 'public' so the first trap doesn't need auto-registration
        snmp_cfg.addV1System(snmpEngine, 'catch-all', 'public')
        snmp_cfg.addVacmUser(snmpEngine, 1, 'catch-all', 'noAuthNoPriv',
                             (1, 3, 6), (1, 3, 6))
        snmp_cfg.addVacmUser(snmpEngine, 2, 'catch-all', 'noAuthNoPriv',
                             (1, 3, 6), (1, 3, 6))

        # SNMPv3 users from [snmpv3] config section
        for key, value in self.cfg.items('snmpv3'):
            # Format: username = authproto:authkey:privproto:privkey
            # or:     username = noauth
            try:
                parts = [p.strip() for p in value.split(':')]
                if parts[0].lower() == 'noauth':
                    snmp_cfg.addV3User(snmpEngine, key)
                    snmp_cfg.addVacmUser(snmpEngine, 3, key, 'noAuthNoPriv',
                                        (1, 3, 6), (1, 3, 6))
                elif len(parts) >= 2:
                    auth_proto_map = {
                        'md5':  snmp_cfg.usmHMACMD5AuthProtocol,
                        'sha':  snmp_cfg.usmHMACSHAAuthProtocol,
                        'sha256': getattr(snmp_cfg, 'usmHMAC128SHA224AuthProtocol',
                                          snmp_cfg.usmHMACSHAAuthProtocol),
                    }
                    priv_proto_map = {
                        'des':   snmp_cfg.usmDESPrivProtocol,
                        'aes':   snmp_cfg.usmAesCfb128Protocol,
                        'aes256': getattr(snmp_cfg, 'usmAesCfb256Protocol',
                                          snmp_cfg.usmAesCfb128Protocol),
                    }
                    auth_proto = auth_proto_map.get(parts[0].lower(),
                                                    snmp_cfg.usmHMACSHAAuthProtocol)
                    auth_key = parts[1]
                    if len(parts) >= 4:
                        priv_proto = priv_proto_map.get(parts[2].lower(),
                                                        snmp_cfg.usmAesCfb128Protocol)
                        priv_key = parts[3]
                        snmp_cfg.addV3User(snmpEngine, key,
                                           auth_proto, auth_key,
                                           priv_proto, priv_key)
                        snmp_cfg.addVacmUser(snmpEngine, 3, key, 'authPriv',
                                            (1, 3, 6), (1, 3, 6))
                    else:
                        snmp_cfg.addV3User(snmpEngine, key, auth_proto, auth_key)
                        snmp_cfg.addVacmUser(snmpEngine, 3, key, 'authNoPriv',
                                            (1, 3, 6), (1, 3, 6))
                    logger.info('Registered SNMPv3 user: %s', key)
            except Exception as e:
                logger.warning('SNMPv3 user config error for %s: %s', key, e)

        def callback(snmpEngine, stateReference, contextEngineId, contextName,
                     varBinds, cbCtx):
            try:
                transport_domain, transport_address = snmpEngine.msgAndPduDsp.getTransportInfo(
                    stateReference)
                host_ip = transport_address[0] if transport_address else 'unknown'
            except Exception:
                host_ip = 'unknown'

            now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
            varbinds_raw = []
            trap_oid = ''
            enterprise_oid = None
            generic_trap = None
            specific_trap = None
            # community and snmp_ver were captured by the processIncomingMsg patch above
            community = _rx_state.get('community')
            snmp_ver = _rx_state.get('snmp_ver', 2)

            for oid, val in varBinds:
                oid_str = str(oid)
                val_str = str(val.prettyPrint() if hasattr(val, 'prettyPrint') else val)
                type_str = type(val).__name__

                # snmpTrapOID.0
                if oid_str.startswith('1.3.6.1.6.3.1.1.4.1'):
                    trap_oid = val_str
                    continue

                varbinds_raw.append({
                    'oid': oid_str,
                    'value': val_str,
                    'value_type': type_str,
                    'oid_name': None,
                })

            if not trap_oid:
                trap_oid = 'unknown'

            raw = {
                'received_at':   now,
                'host_address':  host_ip,
                'community':     community,
                'snmp_version':  snmp_ver,
                'trap_oid':      trap_oid,
                'enterprise_oid': enterprise_oid,
                'generic_trap':  generic_trap,
                'specific_trap': specific_trap,
                'severity':      'info',
                'varbinds':      varbinds_raw,
            }
            self.processor.process(raw)

        snmp_ntfrcv.NotificationReceiver(snmpEngine, callback)
        snmpEngine.transportDispatcher.jobStarted(1)
        return snmpEngine

    def run(self) -> None:
        if not HAS_PYSNMP:
            logger.critical('pysnmp is not installed. '
                            'Install with: pip install pysnmp')
            sys.exit(1)
        self._snmp_engine = self._build_engine()
        self._running = True
        logger.info('SNMP trap receiver started')
        try:
            self._snmp_engine.transportDispatcher.runDispatcher()
        except KeyboardInterrupt:
            pass
        finally:
            self._snmp_engine.transportDispatcher.closeDispatcher()
            logger.info('SNMP trap receiver stopped')

    def stop(self) -> None:
        self._running = False
        if self._snmp_engine:
            try:
                self._snmp_engine.transportDispatcher.jobFinished(1)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# PID file helpers
# ---------------------------------------------------------------------------
def write_pid(pid_file: str) -> None:
    try:
        Path(pid_file).parent.mkdir(parents=True, exist_ok=True)
        with open(pid_file, 'w') as f:
            f.write(str(os.getpid()))
    except Exception as e:
        logger.warning('Could not write PID file %s: %s', pid_file, e)


def remove_pid(pid_file: str) -> None:
    try:
        os.unlink(pid_file)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Privilege drop
# ---------------------------------------------------------------------------
def drop_privileges(user: str, group: str) -> None:
    if os.getuid() != 0:
        return
    try:
        gid = grp.getgrnam(group).gr_gid
        uid = pwd.getpwnam(user).pw_uid
        os.setgroups([gid])
        os.setgid(gid)
        os.setuid(uid)
        logger.info('Dropped privileges to %s:%s (%d:%d)', user, group, uid, gid)
    except Exception as e:
        logger.error('Failed to drop privileges to %s:%s: %s', user, group, e)
        sys.exit(1)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description='SNMP Trap Receiver Daemon for icingaweb2-module-snmptraps')
    parser.add_argument('--config', '-c',
                        default='/etc/icingaweb2/modules/snmptraps/daemon.conf',
                        help='Path to daemon configuration file')
    parser.add_argument('--foreground', '-f', action='store_true',
                        help='Run in foreground (log to stdout, do not daemonise)')
    parser.add_argument('--version', action='version', version='snmptraps-daemon 1.0.0')
    args = parser.parse_args()

    cfg = load_config(args.config)
    setup_logging(
        log_file=cfg.get('daemon', 'log_file', fallback=None),
        log_level=cfg.get('daemon', 'log_level', fallback='INFO'),
        foreground=args.foreground,
    )

    logger.info('Starting snmptraps-daemon (config: %s)', args.config)

    if not HAS_PYSNMP:
        logger.critical('pysnmp not found. Install: pip install pysnmp')
        sys.exit(1)

    db_type = cfg.get('database', 'type', fallback='mysql').lower()
    if db_type in ('mysql', 'mariadb') and not HAS_MYSQL:
        logger.critical(
            'No MySQL backend found. Install one of: '
            'dev-python/pymysql  dev-python/mysql-connector-python  dev-python/mysqlclient')
        sys.exit(1)
    if db_type in ('pgsql', 'postgresql') and not HAS_PGSQL:
        logger.critical(
            'psycopg2 not found. Install: dev-python/psycopg (emerge) or python3-psycopg2 (apt)')
        sys.exit(1)

    # Initialise components
    db = Database(cfg)
    resolver = OidResolver(db)
    filters = FilterEngine(db)
    filters.reload()
    writer = TrapWriter(db)
    resolve_names = cfg.getboolean('daemon', 'resolve_hostnames', fallback=False)
    processor = TrapProcessor(db, resolver, filters, writer, resolve_names)
    receiver = SnmpTrapReceiver(cfg, processor)

    # Drop privileges after binding port 162
    # (binding must happen as root if port < 1024)
    # We bind in receiver.run() which is called after drop for port > 1024;
    # for port 162 we bind first. The design here binds inside run() so
    # we drop AFTER constructing the engine but BEFORE dispatching.
    # For port <= 1024 start as root and use the user/group settings.
    user = cfg.get('daemon', 'user', fallback='icinga')
    group = cfg.get('daemon', 'group', fallback='icinga')

    # PID file
    pid_file = cfg.get('daemon', 'pid_file', fallback='/var/run/snmptraps-daemon.pid')

    def _shutdown(sig, frame):
        logger.info('Signal %d received, shutting down…', sig)
        receiver.stop()
        remove_pid(pid_file)
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    write_pid(pid_file)

    # Build SNMP engine (schedules port bind via asyncio.ensure_future)
    if not HAS_PYSNMP:
        sys.exit(1)

    try:
        receiver._snmp_engine = receiver._build_engine()
    except Exception as e:
        logger.critical('Failed to start SNMP listener: %s', e)
        sys.exit(1)

    # With asyncio transport, openServerMode() uses ensure_future() — the
    # actual socket.bind() is deferred until the event loop runs. We must
    # pump the loop here (while still root) so the bind executes before
    # we drop privileges, otherwise port 162 bind fails silently.
    _loop = receiver._snmp_engine.transportDispatcher.loop
    _loop.run_until_complete(asyncio.sleep(0.2))

    # Drop privileges after port is bound
    if os.getuid() == 0:
        drop_privileges(user, group)

    # Run dispatcher (blocks until stop())
    try:
        receiver._snmp_engine.transportDispatcher.runDispatcher()
    except Exception as e:
        logger.error('Dispatcher error: %s', e)
    finally:
        try:
            receiver._snmp_engine.transportDispatcher.closeDispatcher()
        except Exception:
            pass
        remove_pid(pid_file)
        logger.info('Daemon stopped')


if __name__ == '__main__':
    main()
