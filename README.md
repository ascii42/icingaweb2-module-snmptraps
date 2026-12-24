# icingaweb2-module-snmptraps

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-blue.svg)](https://www.php.net/)
[![Monitoring](https://img.shields.io/badge/Monitoring-Icinga%2FNagios-blue.svg)](https://icinga.com/)
[![Version](https://img.shields.io/badge/version-0.11.0-orange.svg)](module.info)

An IcingaWeb2 module for receiving, displaying, and managing SNMP traps. Includes a built-in PHP daemon — no dependency on `snmptrapd`. Traps are received, optionally filtered and enriched via MIB data, stored in MySQL/PostgreSQL, and exposed through a full web UI with acknowledgement workflow, role-based access control, and native Icinga check integration.

## Features

- **Built-in SNMP trap daemon** — PHP daemon with SNMPv1, SNMPv2c, and SNMPv3 support; binds UDP 162, drops privileges after bind, parallel write workers
- **Deduplication** — repeated traps from the same host+OID are merged; event count and first/last timestamps tracked and shown in the UI
- **Auto-merge** — optionally merge traps from the same host received within a configurable time window (seconds); prefers the entry with a resolved OID name
- **MIB management** — upload standard ASN.1 MIB files via the web UI; OID names are resolved automatically at receive time
- **OID overrides** — customise display name, severity mapping, and message template per OID; value-based severity rules supported
- **Pre-write filter rules** — drop, accept, merge, or tag traps *before* they reach the database; rules have priority, AND/OR condition matching, and multiple operators including time window conditions
- **Filter actions**: `drop` | `accept` | `set_severity` | `add_tag` | `merge` (fold into an existing unacknowledged trap from the same host)
- **Create filter from trap** — one-click button on any event to pre-populate a new filter rule with that trap's data; also available as a bulk action to create an OR-match rule from multiple selected traps
- **Redis spool** — optional Redis-backed ingest queue for high-throughput environments; `icingacli snmptraps setup redis` for guided setup
- **Satellite forwarders** — receive traps forwarded via HTTP ingest from remote snmptrapd instances; source IPs are preserved; heartbeat beacon monitoring via `icingacli snmptraps check satellite`
- **Acknowledgement workflow** — acknowledge individual traps or bulk-acknowledge filtered views with a single click; manually merge selected traps into one
- **Monitoring rules** — define host-pattern-based rules exposed as Icinga checks; alert on unacknowledged traps by severity within a configurable lookback window
- **Passive check push** — per-rule option to push results directly to Icinga2 via its API when a matching trap arrives, without waiting for the next scheduled active check
- **Icinga Notifications integration** — per-rule option to push incidents to the [icinga-notifications](https://github.com/Icinga/icinga-notifications) daemon via Unix socket (OS-user auth, no credentials required) or TCP; one incident per rule, keyed by `snmptrap_rule_id`
- **Event correlation** — OID overrides can designate a *recovery OID*; when a recovery trap arrives, the daemon auto-acknowledges all matching open problem traps from the same host, optionally correlated by a shared varbind value
- **Per-host Icinga check** — `icingacli snmptraps check host` — check any host directly without a monitoring rule; supports `--last-trap-only` and `--reset-on-ok` for auto-recovery
- **IcingaWeb2 Health panel** — daemon and database status (and Redis if configured) shown in the IcingaWeb2 Health overview; dedicated health page at `snmptraps/health`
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

| Daemon Configuration |
|---|
| ![Daemon Configuration](doc/screenshots/09-daemon-config.png) |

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

### 2. Create dedicated service users

```bash
sudo icingacli snmptraps setup user --apply
```

This creates `icinga-snmptraps` and `icinga-snmptraps-redis` system users with their directories. See [Service Users](#service-users) for details.

### 3. Import schema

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

### 4. Configure the daemon

```bash
cp /usr/share/icingaweb2/modules/snmptraps/daemon/snmptraps-daemon.conf.example \
   /etc/icingaweb2/modules/snmptraps/daemon.conf
$EDITOR /etc/icingaweb2/modules/snmptraps/daemon.conf
```

See [Daemon Configuration](#daemon-configuration) for all options.

### 5. Enable the systemd service

```bash
cp /usr/share/icingaweb2/modules/snmptraps/daemon/snmptraps-daemon-php.service \
   /etc/systemd/system/snmptraps-daemon.service
systemctl daemon-reload
systemctl enable --now snmptraps-daemon
```

### 6. Configure the module in IcingaWeb2

Open **Configuration -> Modules -> snmptraps** and set the database connection. The same database the daemon writes to must be configured here.

## Service Users

The recommended setup uses two dedicated system accounts:

| User | Purpose | Home |
|------|---------|------|
| `icinga-snmptraps` | Daemon process user | `/var/lib/icinga-snmptraps` |
| `icinga-snmptraps-redis` | Redis spool process user | `/var/lib/icinga-snmptraps-redis` |

Both are created by `icingacli snmptraps setup user --apply`. The `icinga-snmptraps` user is added to the `icingaweb2` group (to read the module config from `/etc/icingaweb2/`) and `icinga-snmptraps-redis` is added to the `redis` group (to access `/etc/redis/`).

The daemon service (`snmptraps-daemon-php.service`) runs as `icinga-snmptraps` with `AmbientCapabilities=CAP_NET_BIND_SERVICE` so it can bind UDP 162 without root.

## Daemon Configuration

```ini
[daemon]
listen_address        = 0.0.0.0        ; IP to bind (0.0.0.0 = all)
listen_port           = 162            ; UDP port (162 requires root or CAP_NET_BIND_SERVICE)
listen_ipv6           = 0              ; Also open an IPv6 socket
user                  = icinga-snmptraps ; Drop to this user/group after bind
group                 = icinga-snmptraps
pid_file              = /var/run/snmptraps-daemon.pid
log_file              = /var/log/icingaweb2/snmptraps-daemon.log
log_level             = INFO        ; DEBUG | INFO | WARNING | ERROR | CRITICAL
mib_dir               = /etc/icingaweb2/modules/snmptraps/mibs
worker_threads        = 4           ; Parallel DB write workers
filter_reload_interval= 60          ; Seconds between filter rule reloads
resolve_hostnames     = 0           ; Reverse-resolve source IPs (adds latency)
dedup_enabled         = 1           ; Merge repeated traps from same host+OID (0 to disable)
auto_merge_window     = 0           ; Merge traps from same host received within N seconds (0 to disable)

[database]
type     = mysql                    ; mysql | pgsql
host     = localhost
port     = 3306
dbname   = icingaweb2
username = icingaweb2
password = secret

[spool]
type     = file                     ; file | redis | none
dir      = /var/spool/icingatrap
fallback = none                     ; file: fall back to file spool when Redis is unreachable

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
sudo icingacli snmptraps setup user --apply   # create icinga-snmptraps-redis user + dirs (if not done)
sudo icingacli snmptraps setup redis          # dry-run: show current state
sudo icingacli snmptraps setup redis --apply  # write config, start service, update config.ini
```

Options: `--port PORT` (default 6381), `--password PASS`, `--config PATH`, `--log-file PATH`.

The Redis instance runs as a dedicated `icinga-snmptraps-redis` user via `icinga-snmptraps-redis.service` on port 6381 (avoiding conflicts with default Redis 6379, IcingaDB Redis 6380, and Syslog Redis 6382). The config is written to `/etc/redis/icinga-snmptraps.conf`.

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
  "https://monitoring.example.com/icingaweb2/snmptraps/download/daemon-file?file=snmptraps-satellite-setup.sh" \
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
icingacli snmptraps check host --host 10.0.1.100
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

### Option C: Passive check push (daemon-driven, no polling)

Enable **Passive Check** on a monitoring rule to have the daemon push check results directly to Icinga2 via its API. No scheduled active check is needed — results arrive the moment a matching trap is stored.

**Prerequisites:**

1. Configure the Icinga2 API under **Configuration -> snmptraps -> Icinga2 API**:

   ```ini
   [icinga2api]
   url        = https://localhost:5665
   username   = root
   password   = yourpassword
   verify_ssl = 0
   ```

2. Create a passive service on the target host in Icinga2:

   ```icinga2
   object Service "SNMP Traps" {
     host_name             = "fw01"
     check_command         = "dummy"
     enable_active_checks  = false
     enable_passive_checks = true
   }
   ```

3. In the monitor rule editor, enable **Passive Check**, set the **Service Name** (e.g. `SNMP Traps`), and choose an output mode:
   - **Summary** — count-based: `1 critical trap(s)` (one line)
   - **Detailed** — individual trap messages sorted by severity
   - **Last trap only** — the most recently received trap

The daemon auto-discovers the Icinga2 host object by querying `GET /v1/objects/hosts?filter=host.address=="${ip}"`.

### Option D: Icinga Notifications incidents

Enable **Push to Icinga Notifications** on a monitor rule. For each matching trap the daemon pushes **two events**:

1. **Per-trap event** (immediate) — one event per trap with full filterable tags; use this in event rule filters to route by host, trap name, or severity.
2. **Aggregate incident** — current state of the full lookback window; closes automatically when no matching traps remain.

**Setup — Unix socket (recommended for local daemon):**

This is the same transport icingadb uses. The daemon identifies itself by OS username — no password stored in config.

1. Add the daemon OS user to the `icinga-notifications` group:

   ```bash
   sudo icingacli snmptraps setup notifications --apply --restart
   ```

   Or manually: `sudo usermod -aG icinga-notifications icinga-snmptraps && systemctl restart snmptraps-daemon`

2. In Icinga Notifications Web (**Configuration -> Sources**), create a source:
   - **Listener Username**: `icinga-snmptraps` (must match exactly)
   - Leave the password empty (OS-user auth via socket).

3. Create an **Event Rule** in Icinga Notifications Web:
   - Set **Source** to the source above.
   - Filter by any of the tags below — all values are strings.
   - Assign contacts / escalation channels.

4. Enable **Push to Icinga Notifications** on the desired monitor rules.

**Per-trap event tags** (available in event rule filters):

| Tag | Example | Description |
|-----|---------|-------------|
| `snmptrap_rule_id` | `"3"` | Monitor rule DB id |
| `host_address` | `"10.0.1.100"` | Source IP |
| `host_name` | `"fw01.example.com"` | Resolved hostname |
| `trap_name` | `"fgTrapVpnTunDown"` | Symbolic OID name |
| `trap_oid` | `"1.3.6.1.4.1.12356..."` | Numeric OID |
| `severity` | `"error"` | debug/info/notice/warning/error/critical/alert/emergency |
| `community` | `"public"` | SNMPv1/v2c community string |
| `snmp_version` | `"2"` | 1, 2, or 3 |

**Example**: to notify on all critical VPN-down traps: `trap_name` contains `VpnTunDown` AND `severity` = `error`

**Aggregate incident format** (keyed by `snmptrap_rule_id`, closes when window clears):

```json
{
  "name":     "SNMP Traps — My Rule Name",
  "tags":     { "snmptrap_rule_id": "3" },
  "severity": "critical",
  "summary":  "[CRITICAL] \"My Rule Name\": 2 critical trap(s) (last 2h, unacked)",
  "incident": true
}
```

Severity values: `ok` (auto-closes incident), `warning`, `error`, `critical`.

**Setup — TCP (remote daemon or non-default setup):**

```ini
[notifications]
url      = http://localhost:5680
username = snmptraps
password = yourpassword
```

Enable the TCP listener in `/etc/icinga-notifications/config.yml`:
```yaml
listener:
  address: "localhost:5680"
```

**Incident tags** per rule are `{"snmptrap_rule_id": "N"}` where `N` is the rule's database ID, shown in the monitor rule editor URL. Use these in Icinga Notifications event rule filters to route per-rule alerts to different contacts.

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
- **Match mode** — `ALL must match (AND)` or `ANY must match (OR)`
- **Action**: `drop` | `accept` | `set_severity` | `add_tag` | `merge`
- **Conditions**: field + operator + value

### Actions

| Action | Description |
|--------|-------------|
| `drop` | Discard the trap — it is not written to the database |
| `accept` | Accept the trap and stop evaluating further rules |
| `set_severity` | Override the trap's severity (action parameter: severity name, e.g. `warning`) |
| `add_tag` | Attach a text tag to the trap (action parameter: tag text) |
| `merge` | Fold the incoming trap into an existing unacknowledged trap from the same host |

The `merge` action requires a **Merge Target** strategy:

| Strategy | Description |
|----------|-------------|
| First with resolved OID (default) | Find the most recent unacknowledged trap from the same host that has a symbolic OID name |
| First received (oldest) | Merge into the oldest unacknowledged trap from the same host |
| Specific OID | Merge only into a trap matching an exact OID (e.g. `1.3.6.1.4.1.12356.101.6.0.1004`) |

**Example — merge FortiGate diagnostic test traps into their trigger trap:**

A `diag snmp trap send` command on a FortiGate produces a raw OID (`1.3.6.1.4.1.12356.101.1.441.0.999`) paired with a named `fgTrapTest` notification. Configure a merge rule with:
- Condition: `Trap OID` equals `1.3.6.1.4.1.12356.101.1.441.0.999`
- Action: `Merge` / Strategy: `First with resolved OID`

This folds the anonymous OID event into the named `fgTrapTest` entry and increments its event count.

### Condition fields

| Field | Description |
|-------|-------------|
| `host_address` | Source IP address (e.g. `10.0.1.100`) |
| `host_name` | Resolved hostname (e.g. `fw01.example.com`) |
| `community` | SNMPv1/v2c community string |
| `snmpv3_user` | SNMPv3 username |
| `snmp_version` | `1`, `2`, or `3` |
| `trap_oid` | Trap OID in dotted decimal (e.g. `1.3.6.1.4.1.12356.101.6.0.1004`) |
| `trap_name` | Resolved symbolic trap name (e.g. `fgTrapVpnTunDown`) |
| `severity` | Assigned severity (e.g. `warning`) |
| `varbind_oid` | Any varbind OID present in the trap |
| `varbind_value` | Any varbind value present in the trap |
| `received_hour` | Hour of receipt in UTC (0-23) — useful for time-of-day rules |
| `received_weekday` | Day of week (0=Sunday ... 6=Saturday) |
| `received_within` | Match only if another unacknowledged trap from the same host was received within the last N seconds — use this for time-window merge rules |

### Operators

| Operator | Description |
|----------|-------------|
| `eq` / `ne` | Exact match / not equal |
| `contains` / `startswith` / `endswith` | Substring match |
| `regex` | Regular expression |
| `lt` / `gt` / `lte` / `gte` | Numeric comparison |

### Example rules

**Drop test community traps:**
- Priority: 1, Action: `drop`
- Condition: `Community (SNMPv1/v2c)` equals `test`

**Tag critical VPN traps for the NOC:**
- Priority: 10, Action: `add_tag`, Parameter: `noc-alert`
- Condition: `Trap Name` contains `VpnTun`

**Auto-merge link-state traps from core switches (within 30 s):**
- Priority: 20, Action: `merge`, Strategy: First with resolved OID
- Condition: `Host IP` startswith `10.0.0.`
- Condition: `received_within` lte `30`

**Block overnight noise (00:00-05:00 UTC) from monitoring subnet:**
- Priority: 50, Action: `drop`, Match: ALL
- Condition: `Host IP` startswith `10.99.`
- Condition: `received_hour` lte `4`

## Event Correlation (Auto-resolve)

OID overrides support a **Recovery OID** field. When the daemon receives a trap whose OID matches the recovery OID, it automatically acknowledges all open, unacknowledged traps from the same host that have the problem OID.

Configure under **MIB Management -> OID Overrides -> Edit**:

| Field | Description |
|-------|-------------|
| **Resolves OID** | OID of the *problem* trap this trap recovers (numeric or symbolic name) |
| **Resolve Varbind** | Varbind OID or name whose value must match between recovery and problem trap (optional; use for per-interface or per-tunnel correlation) |

**Example — FortiGate VPN tunnel down / up:**

| Override | Resolves OID | Resolve Varbind |
|----------|--------------|-----------------|
| `fgTrapVpnTunUp` | `fgTrapVpnTunDown` | `fgVpnTunEntName` |

When a `fgTrapVpnTunUp` trap arrives, the daemon auto-acknowledges all open `fgTrapVpnTunDown` traps from the same host where `fgVpnTunEntName` has the same value as in the recovery trap.

## IcingaWeb2 Health Panel

The module registers a health hook that appears in the IcingaWeb2 Health overview alongside icingadb and other modules. It checks:

- **Daemon** — whether `snmptraps-daemon` is active (via systemd or pgrep)
- **Database** — whether the configured database is reachable
- **Redis** — only checked when spool type is `redis`; reported as WARNING (not CRITICAL) when a file fallback is configured

Clicking the entry opens the dedicated health page at `snmptraps/health` which shows daemon uptime, PID, trap counts, and Redis queue length.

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
│   │   ├── EventController.php      # trap list / detail / ack / delete / merge
│   │   ├── FilterController.php     # filter rule management + create-from-trap/selection
│   │   ├── HealthController.php     # health page (daemon / DB / Redis status)
│   │   ├── MibController.php        # MIB upload and OID overrides
│   │   ├── MonitorController.php    # monitoring rule management
│   │   ├── StatsController.php      # statistics and charts
│   │   ├── AclController.php        # ACL (role/restriction) reference
│   │   ├── ConfigController.php     # module settings (database, daemon, Icinga2 API, notifications, satellite)
│   │   ├── DirectorController.php   # Director integration + passive check command helpers
│   │   └── DownloadController.php   # serve daemon files for satellite setup
│   └── views/scripts/
│       ├── index/index.phtml        # dashboard
│       ├── event/{index,show}.phtml # trap list and detail
│       ├── filter/{index,edit}.phtml
│       ├── health/index.phtml       # health page
│       ├── mib/{index,upload,override,convert,edit,import}.phtml
│       ├── monitor/{index,edit}.phtml
│       ├── stats/index.phtml        # statistics charts
│       ├── acl/index.phtml
│       └── config/{index,daemon,database,housekeeping,icinga2api,notifications,satellite}.phtml
├── daemon/
│   ├── snmptraps-daemon.php              # SNMP trap receiver daemon
│   ├── snmptraps-daemon.conf.example     # example daemon config
│   ├── snmptraps-daemon-php.service      # systemd unit (runs as icinga-snmptraps)
│   ├── snmptraps-redis.conf.example      # Redis spool instance config
│   ├── icinga-snmptraps-redis.service    # systemd unit for dedicated Redis spool instance
│   ├── snmptrapd-forward.conf.example    # Option A: UDP forward (net-snmp)
│   ├── snmptrapd-http.conf.example       # Option B: HTTP forward (net-snmp)
│   ├── snmptrapd-http-handler.py         # Option B: Python HTTP ingest handler
│   ├── snmptrapd-beacon.py               # Option B: satellite heartbeat beacon
│   ├── snmptrapd-beacon.service          # systemd unit for beacon
│   ├── snmptrapd-beacon.timer            # systemd timer (runs beacon every 5min)
│   └── snmptraps-satellite-setup.sh      # interactive satellite installer
├── library/Snmptraps/
│   ├── Backend/TrapBackend.php      # data access layer
│   └── ProvidedHook/Health.php      # IcingaWeb2 health hook
├── schema/
│   ├── mysql.sql                    # schema + upgrade migrations
│   └── pgsql.sql                    # schema + upgrade migrations
├── public/
│   ├── css/module.less
│   └── js/chart.umd.min.js          # bundled Chart.js for trap histogram
├── configuration.php                # routes, nav, permissions
├── run.php                          # autoloader + hook registration
└── module.info
```

## Database Tables

| Table | Purpose |
|-------|---------|
| `snmptrap` | One row per received trap; `event_count` / `last_seen_at` for dedup |
| `snmptrap_varbind` | Variable bindings (OID/value pairs) for each trap |
| `snmptrap_oid_override` | Per-OID display name, severity mapping, message template, and value-based severity rules |
| `snmptrap_filter` | Pre-write filter rules (priority, AND/OR mode, action, conditions as JSON) |
| `snmptrap_mib` | Registry of uploaded MIB files |
| `snmptrap_oid_map` | Parsed OID-to-name mapping from MIB files |
| `snmptrap_monitor` | Monitoring rules (host patterns, severity threshold, lookback window, passive check config, Icinga Notifications toggle) |
| `snmptrap_satellite` | Satellite forwarder registry; last beacon and trap timestamps |

## Security Considerations

- **Dedicated service users**: Run `icingacli snmptraps setup user --apply` to create `icinga-snmptraps` and `icinga-snmptraps-redis` system users. The daemon binds UDP 162 via `AmbientCapabilities=CAP_NET_BIND_SERVICE` and runs entirely as `icinga-snmptraps` — no root privilege retention.
- **SNMPv3**: Use SNMPv3 with authentication and privacy where possible. SNMPv1/v2c community strings are transmitted in plaintext.
- **Database credentials**: Store the database password in `/etc/icingaweb2/modules/snmptraps/daemon.conf` with mode `0640`, owned by `icinga-snmptraps`.
- **Role separation**: Assign the `snmptraps/view` permission broadly; restrict `snmptraps/delete` and `snmptraps/manage-mibs` to operators.
- **Host restrictions**: Use `snmptraps/filter/host` restrictions to limit what each role can see.
- **HTTP ingest**: Satellite forwarders authenticate via IcingaWeb2 Basic auth. Assign the `snmptraps/ingest` permission to a dedicated machine account; never reuse the admin account.

## Troubleshooting

**Daemon not receiving traps:**
- Verify UDP 162 is reachable: `nc -zu 10.0.1.100 162`
- Check the daemon log: `journalctl -u snmptraps-daemon -f`
- Confirm the daemon is bound: `ss -ulnp | grep 162`
- If the service unit is missing `AmbientCapabilities=CAP_NET_BIND_SERVICE`, the daemon cannot bind port 162 as `icinga-snmptraps`; ensure you are using the bundled `snmptraps-daemon-php.service`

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

**Passive check push not submitting results:**
- Confirm the Icinga2 API credentials are set under **Configuration -> Icinga2 API** and the "Save & Test Connection" button returns success
- The daemon auto-discovers the Icinga2 host object by its IP address. If the host has a different IP configured in Icinga2 than the trap source IP (e.g. NAT), host discovery will fail. Check `journalctl -u snmptraps-daemon` for `passive: no Icinga2 host found for <ip>` messages
- The service must exist on the target host with `enable_active_checks = false` and `enable_passive_checks = true`

**Icinga Notifications push failing (HTTP 0 / no incidents):**
- Run `sudo journalctl -u icinga-notifications` and look for validation errors — an invalid source type or event rule with a broken Source Type field will crash the daemon
- Confirm `icinga-snmptraps` is in the `icinga-notifications` group: `groups icinga-snmptraps`. If you just added it, restart the daemon to pick up the new membership
- For Unix socket transport: verify socket permissions with `ls -la /run/icinga-notifications/api.sock` — the group must include `icinga-snmptraps`
- For TCP transport: confirm `address: "localhost:5680"` is uncommented in `/etc/icinga-notifications/config.yml`
- The source in Icinga Notifications Web must have Type `snmptraps` and Listener Username matching the daemon's OS user (`icinga-snmptraps` for Unix socket) or the configured username for TCP

**Auto-merge not working as expected:**
- Auto-merge matches by `host_address` + time window only; severity is intentionally ignored
- The window is compared against `COALESCE(last_seen_at, received_at)` so dedup-bumped traps stay eligible
- Enable `DEBUG` log level in the daemon config to trace merge decisions

## Author

**Felix Longardt**
- GitHub: [@ascii42](https://github.com/ascii42)
