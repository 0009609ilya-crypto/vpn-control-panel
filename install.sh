#!/usr/bin/env bash
set -Eeuo pipefail

VERSION="0.1.0"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/vpn-control"
CONFIG_DIR="/etc/vpn-control"
DATA_DIR="/var/lib/vpn-control"
BACKUP_DIR="/var/backups/vpn-control"
PUBLIC_PORT="${VPN_CONTROL_PORT:-8443}"
PUBLIC_HOST="${VPN_CONTROL_HOST:-}"
SERVER_NAME="${VPN_CONTROL_SERVER_NAME:-VPN Server}"
ADMIN_LOGIN="${VPN_CONTROL_ADMIN:-admin}"
ADMIN_PASSWORD="${VPN_CONTROL_PASSWORD:-}"
TLS_CERT="${VPN_CONTROL_TLS_CERT:-}"
TLS_KEY="${VPN_CONTROL_TLS_KEY:-}"
NON_INTERACTIVE=0

usage() {
  cat <<'EOF'
VPN Control native installer for Ubuntu 22.04/24.04

Usage:
  sudo ./install.sh [options]

Options:
  --host HOST            Public domain or IP used to open the panel
  --port PORT            Public HTTPS port (default: 8443)
  --server-name NAME     Human-readable server name
  --admin LOGIN          Administrator login (default: admin)
  --password PASSWORD    Administrator password (prefer env in automation)
  --tls-cert PATH        Existing TLS certificate/full chain
  --tls-key PATH         Existing TLS private key
  --non-interactive      Do not prompt; required values must be supplied
  -h, --help             Show this help

Non-interactive example:
  sudo VPN_CONTROL_HOST=vpn.example.com \
       VPN_CONTROL_PASSWORD='strong password' \
       ./install.sh --non-interactive
EOF
}

log() { printf '\033[1;34m[VPN Control]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warning]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --host) PUBLIC_HOST="${2:?missing host}"; shift 2 ;;
    --port) PUBLIC_PORT="${2:?missing port}"; shift 2 ;;
    --server-name) SERVER_NAME="${2:?missing name}"; shift 2 ;;
    --admin) ADMIN_LOGIN="${2:?missing login}"; shift 2 ;;
    --password) ADMIN_PASSWORD="${2:?missing password}"; shift 2 ;;
    --tls-cert) TLS_CERT="${2:?missing path}"; shift 2 ;;
    --tls-key) TLS_KEY="${2:?missing path}"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

[[ ${EUID} -eq 0 ]] || die "Run the installer with sudo"
[[ -f "$SCRIPT_DIR/app/main.py" ]] || die "Installer bundle is incomplete: app/main.py missing"
[[ "$PUBLIC_PORT" =~ ^[0-9]+$ ]] || die "Port must be numeric"
((PUBLIC_PORT >= 1 && PUBLIC_PORT <= 65535)) || die "Port is outside 1..65535"
[[ "$ADMIN_LOGIN" =~ ^[A-Za-z0-9_.-]{1,64}$ ]] || die "Invalid administrator login"

source /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || die "This release supports Ubuntu only"
case "${VERSION_ID:-}" in
  22.04|24.04) ;;
  *) die "Supported Ubuntu releases: 22.04 and 24.04 (found ${VERSION_ID:-unknown})" ;;
esac

if [[ -z "$PUBLIC_HOST" ]]; then
  detected_host="$(hostname -I 2>/dev/null | awk '{print $1}')"
  if [[ $NON_INTERACTIVE -eq 0 ]]; then
    read -r -p "Public domain or server IP [$detected_host]: " PUBLIC_HOST
    PUBLIC_HOST="${PUBLIC_HOST:-$detected_host}"
  else
    PUBLIC_HOST="$detected_host"
  fi
fi
[[ -n "$PUBLIC_HOST" ]] || die "Public host is required"
PUBLIC_HOST="${PUBLIC_HOST#http://}"
PUBLIC_HOST="${PUBLIC_HOST#https://}"
PUBLIC_HOST="${PUBLIC_HOST%%/*}"
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || die "Public host must be a DNS name or IPv4 address"

if [[ -z "$ADMIN_PASSWORD" && $NON_INTERACTIVE -eq 0 ]]; then
  read -r -s -p "Administrator password: " ADMIN_PASSWORD; printf '\n'
  read -r -s -p "Repeat password: " password_repeat; printf '\n'
  [[ "$ADMIN_PASSWORD" == "$password_repeat" ]] || die "Passwords do not match"
fi
[[ ${#ADMIN_PASSWORD} -ge 12 ]] || die "Administrator password must contain at least 12 characters"

if [[ -n "$TLS_CERT" || -n "$TLS_KEY" ]]; then
  [[ -f "$TLS_CERT" && -f "$TLS_KEY" ]] || die "Both --tls-cert and --tls-key must exist"
fi

log "Installing operating-system dependencies"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  python3 python3-venv python3-pip nginx openssl ca-certificates curl

if ss -ltnH "sport = :$PUBLIC_PORT" 2>/dev/null | grep -q . && [[ ! -f /etc/nginx/conf.d/vpn-control.conf ]]; then
  die "TCP port $PUBLIC_PORT is already in use; choose another with --port"
fi

OPENVPN_ENABLED=false
WIREGUARD_ENABLED=false
XRAY_ENABLED=false
MTPROXY_ENABLED=false
LAMPAC_ENABLED=false
[[ -d /etc/openvpn || -x "$(command -v openvpn 2>/dev/null || true)" ]] && OPENVPN_ENABLED=true
[[ -d /etc/wireguard || -x "$(command -v wg 2>/dev/null || true)" ]] && WIREGUARD_ENABLED=true
[[ -f /root/xray_users.py ]] && XRAY_ENABLED=true
[[ -f /etc/mtproto_users.json ]] && MTPROXY_ENABLED=true
[[ -f /opt/lampac/init.conf ]] && LAMPAC_ENABLED=true

OPENVPN_CERT_GLOB="/etc/openvpn/easyrsa3/pki/issued/*.crt"
for candidate in \
  "/etc/openvpn/easyrsa3/pki/issued/*.crt" \
  "/etc/openvpn/easy-rsa/pki/issued/*.crt" \
  "/etc/openvpn/server/easy-rsa/pki/issued/*.crt"; do
  if compgen -G "$candidate" >/dev/null; then OPENVPN_CERT_GLOB="$candidate"; break; fi
done
OPENVPN_STATUS_GLOB="/etc/openvpn/server/logs/*.log"
[[ -d /var/log/openvpn ]] && OPENVPN_STATUS_GLOB="/var/log/openvpn/*.log"

WIREGUARD_CONFIGS_JSON="$(python3 - <<'PY'
import glob, json
print(json.dumps(sorted(glob.glob('/etc/wireguard/*.conf'))))
PY
)"
[[ "$WIREGUARD_CONFIGS_JSON" == "[]" ]] && WIREGUARD_CONFIGS_JSON='["/etc/wireguard/wg0.conf"]'

OPENVPN_SERVICE="$(systemctl list-unit-files 'openvpn*.service' --no-legend 2>/dev/null | awk 'NR==1{print $1}')"
OPENVPN_SERVICE="${OPENVPN_SERVICE:-openvpn-server@server.service}"
WIREGUARD_SERVICE="$(systemctl list-unit-files 'wg-quick@*.service' --no-legend 2>/dev/null | awk 'NR==1{print $1}')"
WIREGUARD_SERVICE="${WIREGUARD_SERVICE:-wg-quick@wg0.service}"

CLIENT_SCRIPT=""
CLIENT_CONFIG_ROOT="/var/lib/vpn-control/client-configs"
CLIENT_MANAGEMENT=false
if [[ -x /root/antizapret/client.sh ]]; then
  CLIENT_SCRIPT="/root/antizapret/client.sh"
  CLIENT_CONFIG_ROOT="/root/antizapret/client"
  CLIENT_MANAGEMENT=true
fi

log "Detected modules: OpenVPN=$OPENVPN_ENABLED WireGuard=$WIREGUARD_ENABLED Xray=$XRAY_ENABLED MTProxy=$MTPROXY_ENABLED Lampac=$LAMPAC_ENABLED"

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR/tls" "$DATA_DIR" "$BACKUP_DIR"
chmod 0700 "$CONFIG_DIR" "$CONFIG_DIR/tls" "$DATA_DIR" "$BACKUP_DIR"

if [[ -d "$INSTALL_DIR/app" ]]; then
  stamp="$(date +%Y%m%d_%H%M%S)"
  log "Backing up the previous installation to $BACKUP_DIR/$stamp.tar.gz"
  tar -czf "$BACKUP_DIR/$stamp.tar.gz" "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR" 2>/dev/null || true
fi

log "Copying application files"
rm -rf "$INSTALL_DIR/app.new"
install -d -m 0755 "$INSTALL_DIR/app.new/static"
install -m 0644 "$SCRIPT_DIR/app/main.py" "$INSTALL_DIR/app.new/main.py"
install -m 0644 "$SCRIPT_DIR/app/settings.py" "$INSTALL_DIR/app.new/settings.py"
install -m 0644 "$SCRIPT_DIR/app/static/index.html" "$INSTALL_DIR/app.new/static/index.html"
rm -rf "$INSTALL_DIR/app.old"
[[ -d "$INSTALL_DIR/app" ]] && mv "$INSTALL_DIR/app" "$INSTALL_DIR/app.old"
mv "$INSTALL_DIR/app.new" "$INSTALL_DIR/app"
install -m 0644 "$SCRIPT_DIR/requirements.txt" "$INSTALL_DIR/requirements.txt"

log "Creating Python virtual environment"
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --disable-pip-version-check --upgrade pip wheel
"$INSTALL_DIR/venv/bin/pip" install --disable-pip-version-check -r "$INSTALL_DIR/requirements.txt"

PASSWORD_HASH="$(ADMIN_PASSWORD="$ADMIN_PASSWORD" python3 - <<'PY'
import hashlib, os, secrets
password = os.environ['ADMIN_PASSWORD'].encode()
iterations = 600_000
salt = secrets.token_bytes(16)
digest = hashlib.pbkdf2_hmac('sha256', password, salt, iterations)
print(f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}")
PY
)"
unset ADMIN_PASSWORD

log "Writing configuration"
PUBLIC_HOST="$PUBLIC_HOST" SERVER_NAME="$SERVER_NAME" \
OPENVPN_ENABLED="$OPENVPN_ENABLED" WIREGUARD_ENABLED="$WIREGUARD_ENABLED" \
XRAY_ENABLED="$XRAY_ENABLED" MTPROXY_ENABLED="$MTPROXY_ENABLED" \
LAMPAC_ENABLED="$LAMPAC_ENABLED" CLIENT_MANAGEMENT="$CLIENT_MANAGEMENT" \
OPENVPN_CERT_GLOB="$OPENVPN_CERT_GLOB" OPENVPN_STATUS_GLOB="$OPENVPN_STATUS_GLOB" \
WIREGUARD_CONFIGS_JSON="$WIREGUARD_CONFIGS_JSON" CLIENT_SCRIPT="$CLIENT_SCRIPT" \
CLIENT_CONFIG_ROOT="$CLIENT_CONFIG_ROOT" OPENVPN_SERVICE="$OPENVPN_SERVICE" \
WIREGUARD_SERVICE="$WIREGUARD_SERVICE" python3 - <<'PY' > "$CONFIG_DIR/config.json"
import json, os
enabled = lambda name: os.environ[name].lower() == 'true'
host = os.environ['PUBLIC_HOST']
services = {'VPN Control': 'vpn-control.service'}
if enabled('OPENVPN_ENABLED'): services['OpenVPN'] = os.environ['OPENVPN_SERVICE']
if enabled('WIREGUARD_ENABLED'): services['WireGuard'] = os.environ['WIREGUARD_SERVICE']
if enabled('XRAY_ENABLED'): services['XHTTP'] = 'xray.service'
if enabled('MTPROXY_ENABLED'): services['MTProxy'] = 'mtproxy.service'
if enabled('LAMPAC_ENABLED'): services['Lampac'] = 'lampac.service'
config = {
  'product_name': 'VPN Control',
  'server_name': os.environ['SERVER_NAME'],
  'public_host': host,
  'listen_host': '127.0.0.1',
  'listen_port': 8787,
  'secure_cookies': True,
  'modules': {
    'openvpn': enabled('OPENVPN_ENABLED'),
    'wireguard': enabled('WIREGUARD_ENABLED'),
    'xray': enabled('XRAY_ENABLED'),
    'mtproxy': enabled('MTPROXY_ENABLED'),
    'lampac': enabled('LAMPAC_ENABLED'),
    'telegram_login': False,
    'client_management': enabled('CLIENT_MANAGEMENT'),
  },
  'paths': {
    'openvpn_cert_glob': os.environ['OPENVPN_CERT_GLOB'],
    'openvpn_status_glob': os.environ['OPENVPN_STATUS_GLOB'],
    'wireguard_configs': json.loads(os.environ['WIREGUARD_CONFIGS_JSON']),
    'client_script': os.environ['CLIENT_SCRIPT'],
    'client_config_root': os.environ['CLIENT_CONFIG_ROOT'],
    'xray_module_path': '/root',
    'lampac_config': '/opt/lampac/init.conf',
    'lampac_names': '/var/lib/vpn-control/lampac_names.json',
    'mtproxy_users': '/etc/mtproto_users.json',
    'requests_db': '/var/lib/vpn-control/requests.db',
  },
  'services': services,
  'mtproxy': {'host': host, 'port': 2443},
  'lampac': {'plugin_url': f'https://{host}:9118/on.js' if enabled('LAMPAC_ENABLED') else ''},
}
print(json.dumps(config, ensure_ascii=False, indent=2))
PY
chmod 0600 "$CONFIG_DIR/config.json"

{
  printf 'PANEL_LOGIN=%s\n' "$ADMIN_LOGIN"
  printf 'PANEL_PASSWORD_HASH=%s\n' "$PASSWORD_HASH"
} > "$CONFIG_DIR/environment"
chmod 0600 "$CONFIG_DIR/environment"

if [[ -n "$TLS_CERT" ]]; then
  install -m 0644 "$TLS_CERT" "$CONFIG_DIR/tls/fullchain.pem"
  install -m 0600 "$TLS_KEY" "$CONFIG_DIR/tls/privkey.pem"
else
  log "Generating a local TLS certificate"
  if [[ "$PUBLIC_HOST" =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
    SAN="IP:$PUBLIC_HOST"
  else
    SAN="DNS:$PUBLIC_HOST"
  fi
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
    -keyout "$CONFIG_DIR/tls/privkey.pem" \
    -out "$CONFIG_DIR/tls/fullchain.pem" \
    -subj "/CN=$PUBLIC_HOST" -addext "subjectAltName=$SAN" >/dev/null 2>&1
  chmod 0600 "$CONFIG_DIR/tls/privkey.pem"
fi

log "Installing systemd and nginx integration"
install -m 0644 "$SCRIPT_DIR/systemd/vpn-control.service" /etc/systemd/system/vpn-control.service
sed -e "s/__PUBLIC_PORT__/$PUBLIC_PORT/g" \
    -e "s/__SERVER_NAME__/$PUBLIC_HOST/g" \
    "$SCRIPT_DIR/nginx/vpn-control.conf.template" > /etc/nginx/conf.d/vpn-control.conf.new
nginx_backup=""
if [[ -f /etc/nginx/conf.d/vpn-control.conf ]]; then
  nginx_backup="/etc/nginx/conf.d/vpn-control.conf.pre-install"
  cp -a /etc/nginx/conf.d/vpn-control.conf "$nginx_backup"
fi
mv /etc/nginx/conf.d/vpn-control.conf.new /etc/nginx/conf.d/vpn-control.conf
install -m 0755 "$SCRIPT_DIR/installer/vpn-controlctl" /usr/local/sbin/vpn-controlctl
install -m 0755 "$SCRIPT_DIR/uninstall.sh" /usr/local/lib/vpn-control-uninstall

if ! nginx -t; then
  if [[ -n "$nginx_backup" ]]; then mv "$nginx_backup" /etc/nginx/conf.d/vpn-control.conf; else rm -f /etc/nginx/conf.d/vpn-control.conf; fi
  die "nginx configuration validation failed; previous configuration restored"
fi
[[ -n "$nginx_backup" ]] && rm -f "$nginx_backup"
systemctl daemon-reload
systemctl enable --now vpn-control.service
systemctl enable --now nginx
systemctl reload nginx

log "Waiting for the application health check"
ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  if curl -fsS http://127.0.0.1:8787/healthz >/dev/null; then ready=1; break; fi
  sleep 1
done
if [[ $ready -ne 1 ]]; then
  systemctl status vpn-control.service --no-pager -l || true
  journalctl -u vpn-control.service -n 60 --no-pager || true
  if [[ -d "$INSTALL_DIR/app.old" ]]; then
    warn "Health check failed; restoring the previous application"
    rm -rf "$INSTALL_DIR/app"
    mv "$INSTALL_DIR/app.old" "$INSTALL_DIR/app"
    systemctl restart vpn-control.service || true
  fi
  die "VPN Control did not become healthy"
fi
rm -rf "$INSTALL_DIR/app.old"

printf '\n'
log "Installation complete"
printf 'Panel: https://%s:%s\n' "$PUBLIC_HOST" "$PUBLIC_PORT"
printf 'Login: %s\n' "$ADMIN_LOGIN"
printf 'Control: sudo vpn-controlctl status|logs|backup|doctor\n'
if [[ -z "$TLS_CERT" ]]; then
  warn "A self-signed TLS certificate was installed. Import a trusted certificate later with vpn-controlctl tls."
fi
