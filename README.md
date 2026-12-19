# icingaweb2-module-snmptraps

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-blue.svg)](https://www.php.net/)
[![Monitoring](https://img.shields.io/badge/Monitoring-Icinga%2FNagios-blue.svg)](https://icinga.com/)
[![Version](https://img.shields.io/badge/version-0.7.0-orange.svg)](module.info)

An IcingaWeb2 module for receiving, displaying, and managing SNMP traps. Includes a built-in PHP daemon — no dependency on `snmptrapd`. Traps are received, optionally filtered and enriched via MIB data, stored in MySQL/PostgreSQL, and exposed through a full web UI with acknowledgement workflow, role-based access control, and native Icinga check integration.

## Features

- **Built-in SNMP trap daemon** — PHP daemon with SNMPv1, SNMPv2c, and SNMPv3 support; binds UDP 162, drops privileges after bind, parallel write workers
- **Deduplication** — repeated traps from the same host+OID are merged; event count and first/last timestamps tracked and shown in the UI
- **MIB management** — upload standard ASN.1 MIB files via the web UI; OID names are resolved automatically at receive time
- **OID overrides** — customise display name, severity mapping, and message template per OID; value-based severity rules supported
- **Pre-write filter rules** — drop, accept, or tag traps *before* they reach the database; rules have priority, AND conditions, and multiple operators
- **Redis spool** — optional Redis-backed ingest queue for high-throughput environments; `icingacli snmptraps setup redis` for guided setup
- **Satellite forwarders** — receive traps forwarded via HTTP ingest from remote snmptrapd instances; source IPs are preserved; heartbeat beacon monitoring via `icingacli snmptraps check satellite`
- **Acknowledgement workflow** — acknowledge individual traps or bulk-acknowledge filtered views with a single click
- **Monitoring rules** — define host-pattern-based rules exposed as Icinga checks; alert on unacknowledged traps by severity within a configurable lookback window
- **Per-host Icinga check** — `icingacli snmptraps check host` — check any host directly without a monitoring rule; supports `--last-trap-only` and `--reset-on-ok` for auto-recovery
- **Role-based access control** — granular permissions (view / acknowledge / delete / manage filters / manage MIBs / configure) and row-level restrictions (host, severity, community)
- **Housekeeping** — configurable trap retention, acknowledged-trap retention, and auto-acknowledgement; scheduleable via cron or run from the web UI
- **Schema migration helper** — `icingacli snmptraps setup db` applies outstanding migrations automatically on both MySQL and PostgreSQL
- **Dashboard** — severity summary boxes and recent-traps quick view on the module landing page

## Screenshots

| Events list with histogram | Event detail |
|---|---|
| ![Events](doc/screenshots/01-events-list.png) | ![Event detail](doc/screenshots/02-event-detail.png) |

| MIB Management | MIB Converter |
|---|---|
| ![MIB Management](doc/screenshots/03-mib-management.png) | ![MIB Converter](doc/screenshots/04-mib-convert.png) |

| Filter Rules | Edit Filter Rule |
|---|---|
| ![Filter Rules](doc/screenshots/05-filter-rules.png) | ![Edit Filter Rule](doc/screenshots/06-filter-edit.png) |

| Access Control | Monitoring Rules |
|---|---|
| ![Access Control](doc/screenshots/07-access-control.png) | ![Monitoring Rules](doc/screenshots/08-monitoring-rules.png) |

| Daemon Configuration | Satellite Forwarders |
|---|---|
| ![Daemon Configuration](doc/screenshots/09-daemon-config.png) | ![Satellites](doc/screenshots/10-satellites.png) |

## Requirements

| Component | Version |
|-----------|---------|
| IcingaWeb2 | 2.9+ |
| PHP | 7.4+ |
| PHP extensions | `pdo_mysql` or `pdo_pgsql`, `sockets`, `pcntl` |
| MySQL / MariaDB **or** PostgreSQL | 5.7+ / 12+ |
| Redis *(optional)* | 6.0+ |

## Installation

### 1. Install module files

```bash
cp -r icingaweb2-module-snmptraps /usr/share/icingaweb2/modules/snmptraps
icingacli module enable snmptraps
```

### 2. Import schema

```bash
# MySQL / MariaDB
mysql -u root -p icingaweb2 < /usr/share/icingaweb2/modules/snmptraps/schema/mysql.sql

# PostgreSQL
psql -U icingaweb2 icingaweb2 < /usr/share/icingaweb2/modules/snmptraps/schema/pgsql.sql
```

**Upgrading from an older version?** Run the schema migration helper instead of applying the schema file manually:

```bash
icingacli snmptraps setup db          # dry-run: show pending migrations
icingacli snmptraps setup db --apply  # apply all pending migrations
```

### 3. Configure the daemon

```bash
cp /usr/share/icingaweb2/modules/snmptraps/daemon/snmptraps-daemon.conf.example \
   /etc/icingaweb2/modules/snmptraps/daemon.conf
$EDITOR /etc/icingaweb2/modules/snmptraps/daemon.conf
```

See [Daemon Configuration](#daemon-configuration) for all options.

### 4. Enable the systemd service

```bash
cp /usr/share/icingaweb2/modules/snmptraps/daemon/snmptraps-daemon-php.service \
   /etc/systemd/system/snmptraps-daemon.service
systemctl daemon-reload
systemctl enable --now snmptraps-daemon
```

### 5. Configure the module in IcingaWeb2

Open **Configuration -> Modules -> snmptraps** and set the database connection. The same database the daemon writes to must be configured here.

## Daemon Configuration

```ini
[daemon]
listen_address        = 0.0.0.0     ; IP to bind (0.0.0.0 = all)
listen_port           = 162         ; UDP port (162 requires root or CAP_NET_BIND_SERVICE)
listen_ipv6           = 0           ; Also open an IPv6 socket
user                  = icinga      ; Drop to this user/group after bind
group                 = icinga
pid_file              = /var/run/snmptraps-daemon.pid
log_file              = /var/log/icingaweb2/snmptraps-daemon.log
log_level             = INFO        ; DEBUG | INFO | WARNING | ERROR | CRITICAL
mib_dir               = /etc/icingaweb2/modules/snmptraps/mibs
worker_threads        = 4           ; Parallel DB write workers
filter_reload_interval= 60          ; Seconds between filter rule reloads
resolve_hostnames     = 0           ; Reverse-resolve source IPs (adds latency)
dedup_enabled         = 1           ; Merge repeated traps from same host+OID (0 to disable)

[database]
type     = mysql                    ; mysql | pgsql
host     = localhost
port     = 3306
dbname   = icingaweb2
username = icingaweb2
password = secret

[spool]
type     = file                     ; file | redis
dir      = /var/spool/icingatrap

[redis]                             ; used when spool.type = redis
host     = 127.0.0.1
port     = 6381
password =
list_key = snmptraps:incoming
db       = 0

[snmpv3]
; Format: username = authproto:authkey:privproto:privkey
;         username = noauth
; Supported auth:  md5 | sha | sha256
; Supported priv:  des | aes | aes256
snmpmonitor = sha:MyAuthPass123:aes:MyPrivPass456
```

## Redis Spool

For high-throughput environments, the daemon can spool received traps through Redis rather than writing directly to the database on each receive. This decouples UDP receive latency from DB write latency and provides a natural buffer.

### Automated setup

```bash
icingacli snmptraps setup redis           # dry-run: show current state
icingacli snmptraps setup redis --apply   # write config, start service, update config.ini
```

Options: `--port PORT` (default 6381), `--password PASS`, `--config PATH`, `--log-file PATH`.

### Health check

```bash
icingacli snmptraps check redis
icingacli snmptraps check redis --warn 500 --crit 2000
```

Output: `[OK] Redis 7.x at 127.0.0.1:6381, queue=0, mem=1.2MB, uptime=3h`

The check reads host/port/password from `config.ini` automatically; use `--host`, `--port`, `--password` to override.

## Satellite Forwarders

Satellites are remote snmptrapd instances that forward traps to the central server via HTTP ingest. This preserves the original source IP (unlike plain UDP forwarding) and allows the central server to register and monitor each satellite's health via a heartbeat beacon.

### Setup options

**Option A — UDP forwarding** (simplest, net-snmp only):

```bash
cp daemon/snmptrapd-forward.conf.example /etc/snmp/snmptrapd.conf
# Edit: replace CENTRAL_IP with the central server's address
systemctl enable --now snmptrapd
```

Limitation: traps will show the satellite's IP as source, not the original device IP.

**Option B — HTTP forwarding** (preserves source IPs):

```bash
# On the satellite (run as root):
curl -fsSL -u USER:PASS -H "Accept: application/json" \
  "https://CENTRAL/snmptraps/download/daemon-file?file=snmptraps-satellite-setup.sh" \
  -o snmptraps-satellite-setup.sh
bash snmptraps-satellite-setup.sh
```

The interactive setup script downloads the Python handler/beacon scripts, configures them, and installs the systemd timer automatically. See **Configuration -> Satellites** in the web UI for the full guide.

### Monitoring satellites from Icinga

```bash
icingacli snmptraps check satellite --satellite sat-01
icingacli snmptraps check satellite --satellite sat-01 --warn-minutes 10 --crit-minutes 60
```

| Flag | Default | Description |
|------|---------|-------------|
| `--satellite` | — | Satellite ID as configured in `SATELLITE_ID` (required) |
| `--warn-minutes` | 10 | Warn threshold: no beacon received within N minutes |
| `--crit-minutes` | 60 | Critical threshold: no beacon received within N minutes |

```icinga2
object CheckCommand "snmptrap_satellite" {
  command = [ "/usr/bin/icingacli", "snmptraps", "check", "satellite" ]
  arguments = {
    "--satellite"    = "$snmptrap_satellite_id$"
    "--warn-minutes" = { value = "$snmptrap_sat_warn$"; required = false }
    "--crit-minutes" = { value = "$snmptrap_sat_crit$"; required = false }
  }
}

apply Service "SNMP Satellite" {
  check_command = "snmptrap_satellite"
  vars.snmptrap_satellite_id = host.vars.snmptrap_satellite_id
  assign where host.vars.snmptrap_satellite_id
}
```

## Icinga Integration

### Option A: Monitoring rule (recommended for groups of hosts)

Define a rule in the web UI under **Monitoring Rules**, then reference it by ID or name in Icinga:

```bash
icingacli snmptraps check rule --id 1
icingacli snmptraps check rule --name "Firewall Cluster"
icingacli snmptraps check rule --name "Firewall Cluster" --include-acked
```

```icinga2
object CheckCommand "snmptrap_monitor" {
  command = [ "/usr/bin/icingacli", "snmptraps", "check", "rule" ]
  arguments = {
    "--id" = "$snmptrap_monitor_id$"
  }
}

apply Service "SNMP Trap Monitor" {
  check_command = "snmptrap_monitor"
  vars.snmptrap_monitor_id = host.vars.snmptrap_monitor_id
  assign where host.vars.snmptrap_monitor_id
}
```

### Option B: Per-host check (no rule needed)

Check all traps from a specific IP or hostname directly:

```bash
icingacli snmptraps check host --host 192.168.1.1
icingacli snmptraps check host --host fw01.example.com --hours 4 --severity warning
icingacli snmptraps check host --host fw01.example.com --include-acked
```

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | — | IP address, FQDN, or short hostname (required) |
| `--hours` | 2 | Lookback window in hours |
| `--severity` | warning | Minimum severity to count (`debug`/`info`/`notice`/`warning`/`error`/`critical`/`alert`/`emergency`) |
| `--unacked` | 1 | Only count unacknowledged traps (`0` to include acknowledged) |
| `--include-acked` | — | Include acknowledged traps, overrides `--unacked` and rule setting |
| `--oid` | — | Only count traps whose OID starts with this prefix |
| `--all` | — | Count all severities, overriding `--severity` |
| `--short` | — | One-line summary output instead of one line per trap |
| `--last-trap-only` | — | Show only the most recent trap; exit code based on that trap alone |
| `--reset-on-ok` | — | If the most recent trap is OK-level (debug/info/notice), force OK — enables auto-recovery |

**Severity -> Icinga state mapping:**

| Severity | Icinga state |
|----------|-------------|
| `debug`, `info`, `notice` | OK (exit 0) |
| `warning` | WARNING (exit 1) |
| `error`, `critical`, `alert`, `emergency` | CRITICAL (exit 2) |
| `unknown` | UNKNOWN (exit 3) |

```icinga2
object CheckCommand "snmptrap_host" {
  command = [ "/usr/bin/icingacli", "snmptraps", "check", "host" ]
  arguments = {
    "--host"           = "$snmptrap_host$"
    "--hours"          = { value = "$snmptrap_hours$";    required = false }
    "--severity"       = { value = "$snmptrap_severity$"; required = false }
    "--last-trap-only" = { set_if = "$snmptrap_last_only$" }
    "--reset-on-ok"    = { set_if = "$snmptrap_reset_on_ok$" }
  }
  vars.snmptrap_host        = "$host.address$"
  vars.snmptrap_hours       = "2"
  vars.snmptrap_severity    = "warning"
  vars.snmptrap_last_only   = false
  vars.snmptrap_reset_on_ok = false
}

apply Service "SNMP Traps" {
  check_command = "snmptrap_host"
  assign where host.vars.snmp_trap_check == true
}
```

### Housekeeping via cron

```bash
# Run daily cleanup
0 2 * * * icingacli snmptraps housekeeping run
```

Housekeeping settings (retention days, acknowledged retention, auto-acknowledge after N hours) are configurable under **Configuration -> snmptraps -> Housekeeping**.

## Filter Rules

Rules are evaluated by the daemon **before** writing to the database, in ascending priority order. The first matching rule wins.

Each rule has:
- **Priority** — lower number = evaluated first
- **Action**: `drop` | `accept` | `set_severity` | `add_tag`
- **Conditions** (all must match / AND): field + operator + value

| Field | Description |
|-------|-------------|
| `host_address` | Source IP address |
| `host_name` | Resolved hostname |
| `community` | SNMPv1/v2c community string |
| `snmp_version` | `1`, `2`, or `3` |
| `trap_oid` | Trap OID (dotted decimal) |
| `trap_name` | Resolved trap name |
| `severity` | Assigned severity |
| `varbind_oid` | Any varbind OID |
| `varbind_value` | Any varbind value |

| Operator | Description |
|----------|-------------|
| `eq` / `ne` | Exact match / not equal |
| `contains` / `startswith` / `endswith` | Substring match |
| `regex` | Regular expression |
| `lt` / `gt` / `lte` / `gte` | Numeric comparison |

## Permissions

| Permission | Description |
|------------|-------------|
| `snmptraps/view` | View received traps |
| `snmptraps/acknowledge` | Acknowledge / unacknowledge traps |
| `snmptraps/delete` | Delete traps from the event list |
| `snmptraps/manage-filters` | Create, edit, and delete filter rules |
| `snmptraps/manage-mibs` | Upload MIBs and manage OID overrides |
| `snmptraps/ingest` | Accept traps via the HTTP ingest API (satellite forwarders) |

| Restriction | Description |
|-------------|-------------|
| `snmptraps/filter/host` | Restrict event list to traps from specific hosts (comma-separated, wildcards allowed) |
| `snmptraps/filter/severity` | Restrict event list to specific severity levels (comma-separated) |
| `snmptraps/filter/community` | Restrict event list to traps received with specific SNMP communities (comma-separated) |

## Module Structure

```
icingaweb2-module-snmptraps/
├── application/
│   ├── clicommands/
│   │   ├── CheckCommand.php         # check rule|host|satellite|redis
│   │   ├── SetupCommand.php         # setup db|redis
│   │   └── HousekeepingCommand.php  # housekeeping run
│   ├── controllers/
│   │   ├── IndexController.php      # dashboard
│   │   ├── EventController.php      # trap list / detail / ack / delete
│   │   ├── FilterController.php     # filter rule management
│   │   ├── MibController.php        # MIB upload and OID overrides
│   │   ├── MonitorController.php    # monitoring rule management
│   │   ├── AclController.php        # ACL (role/restriction) reference
│   │   ├── ConfigController.php     # module settings + satellite status
│   │   └── DownloadController.php   # serve daemon files for satellite setup
│   └── views/scripts/
│       ├── index/index.phtml        # dashboard
│       ├── event/{index,show}.phtml # trap list and detail
│       ├── filter/{index,edit}.phtml
│       ├── mib/{index,upload,override,convert,edit,import}.phtml
│       ├── monitor/{index,edit}.phtml
│       ├── acl/index.phtml
│       └── config/{index,daemon,database,housekeeping,satellite}.phtml
├── daemon/
│   ├── snmptraps-daemon.php              # SNMP trap receiver daemon
│   ├── snmptraps-daemon.conf.example     # example daemon config
│   ├── snmptraps-daemon-php.service      # systemd unit
│   ├── snmptraps-redis.conf.example      # Redis spool instance config
│   ├── snmptrapd-forward.conf.example    # Option A: UDP forward (net-snmp)
│   ├── snmptrapd-http.conf.example       # Option B: HTTP forward (net-snmp)
│   ├── snmptrapd-http-handler.py         # Option B: Python HTTP ingest handler
│   ├── snmptrapd-beacon.py               # Option B: satellite heartbeat beacon
│   ├── snmptrapd-beacon.service          # systemd unit for beacon
│   ├── snmptrapd-beacon.timer            # systemd timer (runs beacon every 5min)
│   └── snmptraps-satellite-setup.sh      # interactive satellite installer
├── library/Snmptraps/
│   └── Backend/TrapBackend.php      # data access layer
├── schema/
│   ├── mysql.sql                    # schema + upgrade migrations
│   └── pgsql.sql                    # schema + upgrade migrations
├── public/
│   ├── css/module.less
│   └── js/chart.umd.min.js          # bundled Chart.js for trap histogram
├── configuration.php                # routes, nav, permissions
├── run.php                          # autoloader
└── module.info
```

## Database Tables

| Table | Purpose |
|-------|---------|
| `snmptrap` | One row per received trap; `event_count` / `last_seen_at` for dedup |
| `snmptrap_varbind` | Variable bindings (OID/value pairs) for each trap |
| `snmptrap_oid_override` | Per-OID display name, severity mapping, message template, and value-based severity rules |
| `snmptrap_filter` | Pre-write filter rules |
| `snmptrap_mib` | Registry of uploaded MIB files |
| `snmptrap_oid_map` | Parsed OID-to-name mapping from MIB files |
| `snmptrap_monitor` | Monitoring rules (host patterns, severity threshold, lookback window) |
| `snmptrap_satellite` | Satellite forwarder registry; last beacon and trap timestamps |

## Security Considerations

- **Daemon privilege drop**: The daemon binds UDP 162 (requires root or `CAP_NET_BIND_SERVICE`), then immediately drops to the configured `user`/`group`.
- **SNMPv3**: Use SNMPv3 with authentication and privacy where possible. SNMPv1/v2c community strings are transmitted in plaintext.
- **Database credentials**: Store the database password in `/etc/icingaweb2/modules/snmptraps/daemon.conf` with mode `0640`, owned by the daemon user.
- **Role separation**: Assign the `snmptraps/view` permission broadly; restrict `snmptraps/delete` and `snmptraps/manage-mibs` to operators.
- **Host restrictions**: Use `snmptraps/filter/host` restrictions to limit what each role can see.
- **HTTP ingest**: Satellite forwarders authenticate via IcingaWeb2 Basic auth. Assign the `snmptraps/ingest` permission to a dedicated machine account; never reuse the admin account.

## Troubleshooting

**Daemon not receiving traps:**
- Verify UDP 162 is reachable: `nc -zu <monitoring-host> 162`
- Check the daemon log: `journalctl -u snmptraps-daemon -f`
- Confirm the daemon is bound: `ss -ulnp | grep 162`
- If running rootless, grant `CAP_NET_BIND_SERVICE`: `setcap cap_net_bind_service=+ep /usr/bin/php`

**OIDs not resolved to names:**
- Upload the relevant MIB files via **MIB Management -> Upload MIB**
- Traps received before MIB upload retain the numeric OID; existing rows are not retroactively resolved

**`icingacli snmptraps check host` returns UNKNOWN — DB connection failed:**
- Check the database section in `/etc/icingaweb2/modules/snmptraps/config.ini`
- The CLI reads from the IcingaWeb2 module config, not the daemon config

**`--reset-on-ok` not triggering even though an OK-level trap was received:**
- The flag ignores `--severity` and queries the absolute most recent trap in the window
- Confirm the trap was received within `--hours` and is unacknowledged (or pass `--unacked 0`)

**Redis fails to start on Redis 8.x:**
- Ensure the config uses `#` comments, not `;` (Redis 8 dropped semicolon support)
- Add `locale-collate "C"` to suppress locale init errors
- Run `icingacli snmptraps setup redis` to diagnose and repair automatically

**PostgreSQL: column does not exist error after upgrade:**
- Run `icingacli snmptraps setup db` to see which migrations are pending
- Run `icingacli snmptraps setup db --apply` to apply them
- If the `snmptrap_satellite` table was created by a superuser, grant access manually:
  `GRANT ALL ON snmptrap_satellite TO icingaweb2;`
  `GRANT USAGE, SELECT ON SEQUENCE snmptrap_satellite_id_seq TO icingaweb2;`

**Satellite showing UNKNOWN / no beacon received:**
- Verify the beacon timer is active on the satellite: `systemctl status snmptrapd-beacon.timer`
- Check beacon script output: `journalctl -u snmptrapd-beacon`
- Confirm `INGEST_URL`, `ICINGA_USER`, `ICINGA_PASS`, and `SATELLITE_ID` are set correctly in the Python scripts
- The HTTP ingest endpoint requires the `Accept: application/json` header to bypass the IcingaWeb2 session redirect

## Author

**Felix Longardt**
- GitHub: [@ascii42](https://github.com/ascii42)
