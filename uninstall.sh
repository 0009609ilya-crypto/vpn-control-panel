#!/usr/bin/env bash
set -Eeuo pipefail

[[ ${EUID} -eq 0 ]] || { echo "Run with sudo" >&2; exit 1; }

if [[ "${1:-}" != "--yes" ]]; then
  read -r -p "Remove VPN Control from this server? Existing VPN services will not be changed. [y/N] " answer
  [[ "$answer" =~ ^[Yy]$ ]] || { echo "Cancelled"; exit 0; }
fi

backup_dir=/var/backups/vpn-control
mkdir -p "$backup_dir"
stamp="$(date +%Y%m%d_%H%M%S)"
archive="$backup_dir/uninstall-$stamp.tar.gz"
tar -czf "$archive" /opt/vpn-control /etc/vpn-control /var/lib/vpn-control 2>/dev/null || true
chmod 0600 "$archive" 2>/dev/null || true

systemctl disable --now vpn-control.service 2>/dev/null || true
rm -f /etc/systemd/system/vpn-control.service
rm -f /etc/nginx/conf.d/vpn-control.conf
systemctl daemon-reload
nginx -t >/dev/null 2>&1 && systemctl reload nginx || true

rm -rf /opt/vpn-control /etc/vpn-control /var/lib/vpn-control
rm -f /usr/local/sbin/vpn-controlctl /usr/local/lib/vpn-control-uninstall

echo "VPN Control removed. Backup retained at: $archive"
