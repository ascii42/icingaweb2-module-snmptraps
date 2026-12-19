#!/usr/bin/env bash
# snmptraps-satellite-setup.sh
# Interactive installer for SNMP trap satellite (Option B: HTTP forwarding)
# Part of icingaweb2-module-snmptraps — https://github.com/ascii42/icingaweb2-module-snmptraps
#
# Run as root on the satellite host:
#   curl -fsSL -u USER:PASS "https://CENTRAL/icingaweb2/snmptraps/download/daemon-file?file=snmptraps-satellite-setup.sh" | bash

set -euo pipefail

INSTALL_DIR="/usr/local/lib/snmptraps"
SYSTEMD_DIR="/etc/systemd/system"
SNMPTRAPD_CONF="/etc/snmp/snmptrapd.conf"
HANDLER_SCRIPT="snmptrapd-http-handler.py"
BEACON_SCRIPT="snmptrapd-beacon.py"

# --- helpers ---
die()  { echo; echo "ERROR: $*" >&2; exit 1; }
info() { echo "  [*] $*"; }
ok()   { echo "  [+] $*"; }

prompt() {
    local var="$1" msg="$2" default="${3:-}"
    local input
    if [[ -n "$default" ]]; then
        read -r -p "    ${msg} [${default}]: " input
        printf -v "$var" '%s' "${input:-$default}"
    else
        while true; do
            read -r -p "    ${msg}: " input
            [[ -n "$input" ]] && break
            echo "    (required — please enter a value)"
        done
        printf -v "$var" '%s' "$input"
    fi
}

prompt_pass() {
    local var="$1" msg="$2"
    local input
    while true; do
        read -r -s -p "    ${msg}: " input
        echo
        [[ -n "$input" ]] && break
        echo "    (required — please enter a value)"
    done
    printf -v "$var" '%s' "$input"
}

# --- root check ---
[[ $EUID -eq 0 ]] || die "Run as root (e.g. sudo bash $0)"

echo ""
echo "========================================"
echo "  SNMP Trap Satellite Setup (Option B)"
echo "========================================"
echo ""
echo "  Installs the HTTP trap forwarder and heartbeat beacon on this satellite."
echo "  Requires an IcingaWeb2 user with 'snmptraps/ingest' permission on the"
echo "  central server."
echo ""

# --- gather config ---
echo "--- Configuration ---"
echo ""

prompt INGEST_BASE_URL "Central server base URL" "https://icinga.example.com/icingaweb2"
prompt ICINGA_USER     "IcingaWeb2 ingest username" "snmptraps-satellite"
prompt_pass ICINGA_PASS "IcingaWeb2 ingest password"
prompt SATELLITE_ID    "Satellite ID" "$(hostname -s)"
prompt SNMP_COMMUNITY  "SNMP community string" "public"

# Strip trailing slash
INGEST_BASE_URL="${INGEST_BASE_URL%/}"
DOWNLOAD_BASE="${INGEST_BASE_URL}/snmptraps/download/daemon-file?file="
INGEST_URL="${INGEST_BASE_URL}/snmptraps/api/ingest"
BEACON_URL="${INGEST_BASE_URL}/snmptraps/api/beacon"

echo ""
echo "--- Summary ---"
echo ""
echo "  Central URL:   ${INGEST_BASE_URL}"
echo "  Ingest URL:    ${INGEST_URL}"
echo "  Satellite ID:  ${SATELLITE_ID}"
echo "  Install dir:   ${INSTALL_DIR}"
echo ""
read -r -p "  Proceed with installation? [y/N] " confirm
[[ "${confirm,,}" == "y" ]] || { echo "Aborted."; exit 0; }
echo ""

# --- dependency checks ---
info "Checking dependencies..."
command -v python3 >/dev/null 2>&1 || die "python3 is not installed"
command -v systemctl >/dev/null 2>&1 || die "systemd/systemctl not found"
command -v curl >/dev/null 2>&1 || die "curl is not installed"
if ! command -v snmptrapd >/dev/null 2>&1; then
    echo ""
    echo "  [!] snmptrapd not found. Install it first:"
    echo "      Debian/Ubuntu:  apt-get install snmptrapd"
    echo "      RHEL/Rocky:     dnf install net-snmp"
    die "snmptrapd required"
fi
ok "Dependencies OK"

# --- create install directory ---
info "Creating ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
ok "Directory ready"

# --- download Python scripts ---
info "Downloading scripts from central server..."
for script in "${HANDLER_SCRIPT}" "${BEACON_SCRIPT}"; do
    info "  ${script}..."
    if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
         -H "Accept: application/json" \
         "${DOWNLOAD_BASE}${script}" -o "${INSTALL_DIR}/${script}"; then
        die "Failed to download ${script} — check URL and credentials"
    fi
    chmod +x "${INSTALL_DIR}/${script}"
done
ok "Scripts installed"

# --- configure handler ---
info "Configuring ${HANDLER_SCRIPT}..."
sed -i \
    -e "s|^INGEST_URL[ ]*=.*|INGEST_URL = \"${INGEST_URL}\"|" \
    -e "s|^ICINGA_USER[ ]*=.*|ICINGA_USER = \"${ICINGA_USER}\"|" \
    -e "s|^ICINGA_PASS[ ]*=.*|ICINGA_PASS = \"${ICINGA_PASS}\"|" \
    -e "s|^SATELLITE_ID[ ]*=.*|SATELLITE_ID = \"${SATELLITE_ID}\"|" \
    "${INSTALL_DIR}/${HANDLER_SCRIPT}"
ok "${HANDLER_SCRIPT} configured"

# --- configure beacon ---
info "Configuring ${BEACON_SCRIPT}..."
sed -i \
    -e "s|^BEACON_URL[ ]*=.*|BEACON_URL = \"${BEACON_URL}\"|" \
    -e "s|^ICINGA_USER[ ]*=.*|ICINGA_USER = \"${ICINGA_USER}\"|" \
    -e "s|^ICINGA_PASS[ ]*=.*|ICINGA_PASS = \"${ICINGA_PASS}\"|" \
    -e "s|^SATELLITE_ID[ ]*=.*|SATELLITE_ID = \"${SATELLITE_ID}\"|" \
    "${INSTALL_DIR}/${BEACON_SCRIPT}"
ok "${BEACON_SCRIPT} configured"

# --- write snmptrapd.conf ---
info "Writing ${SNMPTRAPD_CONF}..."
if [[ -f "${SNMPTRAPD_CONF}" ]]; then
    cp "${SNMPTRAPD_CONF}" "${SNMPTRAPD_CONF}.bak.$(date +%Y%m%d%H%M%S)"
    info "  Existing config backed up"
fi
cat > "${SNMPTRAPD_CONF}" <<SNMPCFG
# /etc/snmp/snmptrapd.conf
# Generated by snmptraps-satellite-setup.sh on $(date -u '+%Y-%m-%d %H:%M UTC')
# Central: ${INGEST_BASE_URL}
# Satellite: ${SATELLITE_ID}

authCommunity log,execute,net ${SNMP_COMMUNITY}
traphandle default python3 ${INSTALL_DIR}/${HANDLER_SCRIPT}
disableAuthorization yes
SNMPCFG
ok "snmptrapd.conf written"

# --- install systemd units ---
info "Downloading systemd units..."
for unit in snmptrapd-beacon.service snmptrapd-beacon.timer; do
    if ! curl -fsSL -u "${ICINGA_USER}:${ICINGA_PASS}" \
         -H "Accept: application/json" \
         "${DOWNLOAD_BASE}${unit}" -o "${SYSTEMD_DIR}/${unit}"; then
        die "Failed to download ${unit}"
    fi
done

# Update ExecStart path in beacon service unit
sed -i \
    "s|/usr/local/lib/snmptraps/snmptrapd-beacon.py|${INSTALL_DIR}/${BEACON_SCRIPT}|g" \
    "${SYSTEMD_DIR}/snmptrapd-beacon.service"

ok "Systemd units installed to ${SYSTEMD_DIR}"

# --- enable and start ---
info "Reloading systemd daemon..."
systemctl daemon-reload

info "Enabling and starting snmptrapd..."
systemctl enable --now snmptrapd

info "Enabling beacon timer..."
systemctl enable --now snmptrapd-beacon.timer

echo ""
echo "========================================"
echo "  Installation Complete"
echo "========================================"
echo ""
echo "  Satellite ID:  ${SATELLITE_ID}"
echo "  Forwarding to: ${INGEST_URL}"
echo "  Beacon every:  5 minutes"
echo ""
echo "  Test the beacon now:"
echo "    systemctl start snmptrapd-beacon.service && journalctl -u snmptrapd-beacon -n 20"
echo ""
echo "  Monitor with:"
echo "    icingacli snmptraps check satellite --satellite ${SATELLITE_ID}"
echo ""
echo "  View on central server:"
echo "    ${INGEST_BASE_URL}/snmptraps/config/satellite"
echo ""
