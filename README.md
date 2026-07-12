# VPN Control 0.1.0

Native self-hosted administration panel for Ubuntu VPN servers. It packages the dashboard, client inventory, active connections, traffic, logs, system health and error center as a standalone product.

Licensed under the [MIT License](LICENSE).

VPN Control does **not** install or reconfigure VPN services. It detects compatible services already present on the host and enables the corresponding modules.

## Supported systems

- Ubuntu Server 22.04 LTS
- Ubuntu Server 24.04 LTS
- Python 3.10 or newer
- systemd and nginx

Detected integrations:

- OpenVPN
- WireGuard
- optional Xray adapter (`xray_users.py`)
- optional MTProxy
- optional Lampac
- optional AntiZapret-compatible `client.sh` management actions

On a generic OpenVPN/WireGuard host, inventory, connections, traffic, logs and health work in read-only mode. Creating and deleting profiles is enabled only when a compatible client-management script is detected.

## Installation

Copy and extract the release archive on the target Ubuntu server:

```bash
tar -xzf vpn-control-panel-0.1.0.tar.gz
cd vpn-control-panel-0.1.0
sudo ./install.sh
```

The installer asks for:

- public domain or server IP;
- administrator password;
- public HTTPS port (default `8443`).

Example with an existing TLS certificate:

```bash
sudo ./install.sh \
  --host vpn.example.com \
  --port 8443 \
  --server-name "Sweden VPN" \
  --tls-cert /etc/letsencrypt/live/vpn.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/vpn.example.com/privkey.pem
```

Non-interactive installation:

```bash
sudo VPN_CONTROL_HOST=vpn.example.com \
     VPN_CONTROL_PASSWORD='use-a-long-random-password' \
     ./install.sh --non-interactive
```

If no certificate is supplied, the installer generates a self-signed certificate. Browsers will warn about it until a trusted certificate is installed.

## Administration

```bash
sudo vpn-controlctl status
sudo vpn-controlctl logs
sudo vpn-controlctl doctor
sudo vpn-controlctl backup
sudo vpn-controlctl restart
sudo vpn-controlctl password
sudo vpn-controlctl tls FULLCHAIN.pem PRIVKEY.pem
sudo vpn-controlctl config
```

Uninstall:

```bash
sudo vpn-controlctl uninstall
```

The uninstaller creates a final backup and does not remove or modify OpenVPN, WireGuard, Xray, MTProxy or Lampac.

## Files installed

| Path | Purpose |
|---|---|
| `/opt/vpn-control` | application and Python environment |
| `/etc/vpn-control/config.json` | module, service and path configuration |
| `/etc/vpn-control/environment` | administrator login and PBKDF2 password hash |
| `/etc/vpn-control/tls` | TLS certificate and private key |
| `/var/lib/vpn-control` | panel-owned state |
| `/var/backups/vpn-control` | update and uninstall backups |
| `/etc/systemd/system/vpn-control.service` | native service |
| `/etc/nginx/conf.d/vpn-control.conf` | HTTPS reverse proxy |

## Configuration

The installer detects common paths. For a custom deployment, edit:

```bash
sudoedit /etc/vpn-control/config.json
sudo python3 -m json.tool /etc/vpn-control/config.json >/dev/null
sudo systemctl restart vpn-control
```

The full schema is shown in `config/config.example.json`.

## Updating

Extract a newer release and run its `install.sh` again with the same host and port. The installer creates a backup before replacing the application.

## Security model

- the application listens only on `127.0.0.1:8787`;
- nginx exposes HTTPS and applies security headers and login rate limiting;
- passwords are stored as salted PBKDF2-SHA256 hashes;
- authentication cookies are `HttpOnly`, `Secure` and `SameSite=Lax`;
- ten failed application-level login attempts per five minutes are blocked;
- API documentation endpoints are disabled;
- backups and configuration are mode `0600`/`0700`.

The service currently runs as root because supported integrations read and update root-owned VPN configuration and may restart systemd services. Expose it only through the supplied nginx configuration, use a strong password, and prefer an IP allowlist or management VPN for sensitive deployments. A future architecture can split privileged operations into a constrained helper service.

## Scope of version 0.1.0

- native Ubuntu installation and removal;
- reusable product branding and configuration;
- automatic module detection;
- dashboard and error center;
- OpenVPN/WireGuard inventory;
- compatibility mode for the existing AntiZapret client-management script;
- self-signed or user-supplied TLS;
- backup, diagnostics and password rotation.

The application smoke test and installer smoke test have passed. Before using it on a production server, create a backup and validate the installation in a staging environment matching your VPN configuration.
