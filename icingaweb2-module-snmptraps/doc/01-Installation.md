# Installation

## Requirements

| Component | Minimum version |
|-----------|----------------|
| IcingaWeb2 | 2.9+ |
| PHP | 7.4+ (8.x recommended) |
| Database | MySQL 5.7+ / MariaDB 10.3+ **or** PostgreSQL 12+ |

### PHP Extensions

#### Web application (served by web server, e.g. Apache / php-fpm)

| Extension | Package (Debian/Ubuntu) | Purpose |
|-----------|------------------------|---------|
| `ext-pdo` | `php-pdo` *(usually pre-installed)* | Database access |
| `ext-pdo_mysql` **or** `ext-pdo_pgsql` | `php-mysql` / `php-pgsql` | Database driver |
| `ext-json` | *(built-in since PHP 7.1)* | JSON encode/decode |
| `ext-mbstring` | `php-mbstring` | Multi-byte string truncation |
| `ext-zip` | `php-zip` | MIB ZIP export |

#### PHP daemon (CLI, `snmptraps-daemon.php`)

| Extension | Package (Debian/Ubuntu) | Purpose |
|-----------|------------------------|---------|
| `ext-sockets` | `php-sockets` | Raw UDP socket for trap reception |
| `ext-pdo` + driver | see above | Database access |
| `ext-pcntl` | `php-pcntl` | Signal handling / daemonization |
| `ext-posix` | `php-posix` | Privilege drop (`posix_setuid`) |
| `ext-openssl` | `php-openssl` *(usually pre-installed)* | SNMPv3 AES/DES decryption |
| `ext-hash` | *(built-in since PHP 7.4)* | SNMPv3 HMAC authentication |

#### Install all in one command (Debian / Ubuntu)

```bash
apt-get install php-mbstring php-zip php-sockets php-pcntl php-posix php-mysql
# PostgreSQL instead of MySQL:
# apt-get install php-mbstring php-zip php-sockets php-pcntl php-posix php-pgsql
```

---

## 1. Install the Module

```bash
# From this repository
cp -r icingaweb2-module-snmptraps /usr/share/icingaweb2/modules/snmptraps

# Or clone directly
git clone https://github.com/ascii42/icingaweb2-module-snmptraps \
    /usr/share/icingaweb2/modules/snmptraps
```

Enable it in IcingaWeb2:

```bash
icingacli module enable snmptraps
```

---

## 2. Database Schema

### MySQL / MariaDB

```bash
mysql -u root -p <your_database> < /usr/share/icingaweb2/modules/snmptraps/schema/mysql.sql
```

### PostgreSQL

```bash
psql -U icingaweb2 <your_database> < /usr/share/icingaweb2/modules/snmptraps/schema/pgsql.sql
```

The schema creates six tables prefixed `snmptrap_*`. The schema file is idempotent (`IF NOT EXISTS` / `IF NOT EXISTS` migrations) and safe to re-run on upgrades.

---

## 3. Configure the Module

Open **Configuration -> Modules -> snmptraps -> Config** in IcingaWeb2 and set:

| Setting | Description |
|---------|-------------|
| Database Resource | IcingaWeb2 resource pointing to the database that holds the `snmptrap_*` tables |
| MIB Directory | Writable path where uploaded MIB files are stored (e.g. `/etc/icingaweb2/modules/snmptraps/mibs`) |

Create the MIB directory and make it writable by the web server user:

```bash
mkdir -p /etc/icingaweb2/modules/snmptraps/mibs
chown www-data:icingaweb2 /etc/icingaweb2/modules/snmptraps/mibs
chmod 2750 /etc/icingaweb2/modules/snmptraps/mibs
```

---

## 4. Daemon Setup

The daemon is a pure-PHP CLI script (`daemon/snmptraps-daemon.php`) with no Python dependency.

### Daemon configuration

```bash
cp /usr/share/icingaweb2/modules/snmptraps/daemon/snmptraps-daemon.conf.example \
   /etc/icingaweb2/modules/snmptraps/daemon.conf

$EDITOR /etc/icingaweb2/modules/snmptraps/daemon.conf
```

Mandatory settings in `daemon.conf`:

```ini
[database]
type     = mysql
host     = localhost
port     = 3306
name     = icingaweb2
user     = icingaweb2
password = secret
```

All other settings (listen address/port, SNMPv3 users, MIB directory, housekeeping) can be managed via the web UI at **Configuration -> Modules -> snmptraps -> Daemon**.

### Firewall / port

The daemon listens on **UDP 162** by default (requires root or `CAP_NET_BIND_SERVICE`). It drops privileges after binding. Adjust `listen_port` in `daemon.conf` if you want an unprivileged port and redirect with iptables:

```bash
iptables -t nat -A PREROUTING -p udp --dport 162 -j REDIRECT --to-port 1620
```

### systemd service

```bash
cp /usr/share/icingaweb2/modules/snmptraps/daemon/snmptraps-daemon.service \
   /etc/systemd/system/snmptraps-daemon.service

systemctl daemon-reload
systemctl enable snmptraps-daemon
systemctl start  snmptraps-daemon
systemctl status snmptraps-daemon
```

The service starts as `root` (to bind UDP 162), then drops to user `icinga`.  
Adjust `daemon_user` / `daemon_group` in the web UI daemon config if needed.

The daemon user must be in the `icingaweb2` group to read the module config:

```bash
usermod -a -G icingaweb2 icinga
```

---

## 5. SNMPv3 Users

Add SNMPv3 users via the web UI (**Configuration -> Modules -> snmptraps -> Daemon -> Add SNMPv3 User**), or manually in `daemon.conf`:

```ini
[snmpv3_users]
trapuser = SHA:authpassphrase:AES:privpassphrase
```

Format: `username = <auth_proto>:<auth_key>:<priv_proto>:<priv_key>`  
Supported auth: `MD5`, `SHA`, `SHA224`, `SHA256`, `SHA384`, `SHA512`  
Supported priv: `DES`, `AES`, `AES192`, `AES256`

Enable `v3_accept_any = 1` to also accept unauthenticated SNMPv3 traps (noAuthNoPriv / authNoPriv from unknown users).

---

## 6. Direct Hosts to Send Traps

Configure your devices to send SNMP traps to the IcingaWeb2 server on UDP 162.

### Net-SNMP test

```bash
# SNMPv2c
snmptrap -v2c -c public <server> '' 1.3.6.1.4.1.8072.2.3.0.1

# SNMPv3
snmptrap -v3 -u trapuser -l authPriv -a SHA -A authpass -x AES -X privpass \
    <server> '' 1.3.6.1.4.1.8072.2.3.0.1
```

---

## 7. Permissions

Assign roles in **Configuration -> Authentication -> Roles**:

| Permission | Description |
|------------|-------------|
| `snmptraps/view` | View trap list and detail pages |
| `snmptraps/acknowledge` | Acknowledge and unacknowledge traps |
| `snmptraps/delete` | Delete traps |
| `snmptraps/manage-filters` | Create and edit filter / ACL rules |
| `snmptraps/manage-mibs` | Upload MIB files, manage OID overrides |

---

## 8. MIB Management

Upload vendor MIB files at **SNMP Traps -> MIBs -> Upload MIB**. After uploading, click **Convert** to import trap definitions as OID overrides, or **Re-index** to populate the OID name map used for display.

Export all OID overrides as JSON for backup or cross-system migration via the **Export Overrides (JSON)** button. Import them back with **Import Overrides**.

Export all uploaded MIB files as a single ZIP archive via **Export MIBs (ZIP)** (requires `ext-zip` / `php-zip`).

---

## 9. Upgrading

```bash
# Replace module files, then re-run the schema (migrations are idempotent):
mysql -u root -p <your_database> < schema/mysql.sql
systemctl restart snmptraps-daemon
```

---

## Troubleshooting

| Symptom | Check |
|---------|-------|
| No traps appearing | Is the daemon running? `systemctl status snmptraps-daemon` |
| Daemon fails to start | `journalctl -u snmptraps-daemon -n 50` |
| OIDs show as numeric | Upload the relevant MIB or add an OID override |
| Traps dropped silently | Check filter rules — a `drop` rule may match |
| Permission denied on MIB dir | `chown www-data:icingaweb2 /etc/icingaweb2/modules/snmptraps/mibs` |
| SNMPv3 traps not received | Check daemon log for auth errors; verify auth/priv proto and keys |
| Config not reloading | Ensure daemon user is in `icingaweb2` group: `usermod -a -G icingaweb2 icinga` |
| ZIP export fails | Install `php-zip`: `apt-get install php-zip` |
