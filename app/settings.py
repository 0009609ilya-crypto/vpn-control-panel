from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


DEFAULTS: dict[str, Any] = {
    "product_name": "VPN Control",
    "server_name": "VPN Server",
    "public_host": "",
    "listen_host": "127.0.0.1",
    "listen_port": 8787,
    "secure_cookies": True,
    "modules": {
        "openvpn": True,
        "wireguard": True,
        "xray": False,
        "mtproxy": False,
        "lampac": False,
        "telegram_login": False,
        "client_management": False,
    },
    "paths": {
        "openvpn_cert_glob": "/etc/openvpn/easyrsa3/pki/issued/*.crt",
        "openvpn_status_glob": "/etc/openvpn/server/logs/*.log",
        "wireguard_configs": [
            "/etc/wireguard/antizapret.conf",
            "/etc/wireguard/vpn.conf",
        ],
        "client_script": "/root/antizapret/client.sh",
        "client_config_root": "/root/antizapret/client",
        "xray_module_path": "/root",
        "lampac_config": "/opt/lampac/init.conf",
        "lampac_names": "/var/lib/vpn-control/lampac_names.json",
        "mtproxy_users": "/etc/mtproto_users.json",
        "requests_db": "/var/lib/vpn-control/requests.db",
    },
    "services": {
        "Core": "antizapret.service",
        "OpenVPN AntiZapret TCP": "openvpn-server@antizapret-tcp.service",
        "OpenVPN AntiZapret UDP": "openvpn-server@antizapret-udp.service",
        "OpenVPN VPN TCP": "openvpn-server@vpn-tcp.service",
        "OpenVPN VPN UDP": "openvpn-server@vpn-udp.service",
        "WireGuard": "wg-quick@antizapret.service",
        "XHTTP": "xray.service",
        "MTProxy": "mtproxy.service",
        "VPN Control": "vpn-control.service",
        "Lampac": "lampac.service",
    },
    "mtproxy": {"host": "", "port": 2443},
    "lampac": {"plugin_url": ""},
    "telegram": {"bot_token_env": "BOT_TOKEN", "admin_id_env": "TELEGRAM_USER_ID"},
}


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


class Settings:
    def __init__(self, data: dict[str, Any], config_path: Path):
        self.data = data
        self.config_path = config_path

    def get(self, dotted: str, default: Any = None) -> Any:
        value: Any = self.data
        for part in dotted.split("."):
            if not isinstance(value, dict) or part not in value:
                return default
            value = value[part]
        return value

    def module(self, name: str) -> bool:
        return bool(self.get(f"modules.{name}", False))

    def path(self, name: str) -> str:
        return str(self.get(f"paths.{name}", ""))

    def public(self) -> dict[str, Any]:
        return {
            "product_name": self.get("product_name"),
            "server_name": self.get("server_name"),
            "public_host": self.get("public_host"),
            "modules": self.get("modules", {}),
            "lampac_plugin_url": self.get("lampac.plugin_url", ""),
        }


def load_settings() -> Settings:
    config_path = Path(os.getenv("VPN_CONTROL_CONFIG", "/etc/vpn-control/config.json"))
    override: dict[str, Any] = {}
    if config_path.exists():
        with config_path.open(encoding="utf-8") as handle:
            override = json.load(handle)
    data = _merge(DEFAULTS, override)

    data["product_name"] = os.getenv("VPN_CONTROL_PRODUCT_NAME", data["product_name"])
    data["server_name"] = os.getenv("VPN_CONTROL_SERVER_NAME", data["server_name"])
    data["public_host"] = os.getenv("VPN_CONTROL_PUBLIC_HOST", data["public_host"])
    return Settings(data, config_path)


settings = load_settings()
