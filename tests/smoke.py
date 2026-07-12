from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
sys.path.insert(0, str(APP))


def password_hash(password: str) -> str:
    iterations = 10_000
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


with tempfile.TemporaryDirectory() as temp_dir:
    temp = Path(temp_dir)
    config = {
        "product_name": "VPN Control Test",
        "server_name": "Test Server",
        "public_host": "vpn.test",
        "secure_cookies": True,
        "modules": {
            "openvpn": False,
            "wireguard": False,
            "xray": False,
            "mtproxy": False,
            "lampac": False,
            "telegram_login": False,
            "client_management": False,
        },
        "paths": {
            "requests_db": str(temp / "requests.db"),
            "lampac_names": str(temp / "lampac_names.json"),
            "lampac_config": str(temp / "lampac.json"),
            "mtproxy_users": str(temp / "mtproxy.json"),
            "client_config_root": str(temp / "clients"),
            "client_script": "",
            "wireguard_configs": [],
            "openvpn_cert_glob": str(temp / "*.crt"),
            "openvpn_status_glob": str(temp / "*.log"),
            "xray_module_path": str(temp),
        },
        "services": {"VPN Control": "vpn-control.service"},
    }
    config_path = temp / "config.json"
    config_path.write_text(json.dumps(config))
    os.environ["VPN_CONTROL_CONFIG"] = str(config_path)
    os.environ["PANEL_LOGIN"] = "admin"
    os.environ["PANEL_PASSWORD_HASH"] = password_hash("correct horse battery staple")

    from main import app

    with TestClient(app, base_url="https://vpn.test") as client:
        assert client.get("/healthz").status_code == 200
        public = client.get("/api/config")
        assert public.status_code == 200
        assert public.json()["product_name"] == "VPN Control Test"

        assert client.get("/api/stats").status_code == 401
        assert client.post("/api/login", json={"login": "admin", "password": "wrong"}).status_code == 401
        login = client.post(
            "/api/login",
            json={"login": "admin", "password": "correct horse battery staple"},
        )
        assert login.status_code == 200
        assert client.get("/api/stats").status_code == 200
        assert client.get("/api/clients").json() == {"openvpn": [], "wireguard": [], "xray": []}

print("smoke tests passed")
