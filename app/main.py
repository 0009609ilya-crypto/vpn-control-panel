import subprocess
import glob
import os
import secrets
import hashlib
import hmac
import time
import urllib.parse as _url_proxy
import sqlite3
import httpx
import re as _re_proxy
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, Depends, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from dotenv import load_dotenv
from settings import settings

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
load_dotenv("/etc/vpn-control/environment")


class DisabledXrayAdapter:
    """Keeps the panel usable when Xray integration is not installed."""
    @staticmethod
    def list_users(): return []
    @staticmethod
    def get_user_stats(): return []
    @staticmethod
    def get_user(_name): return None
    @staticmethod
    def make_vless_url(_uuid, _name): return ""
    @staticmethod
    def add_user(_name, _vpn_type): raise RuntimeError("Модуль Xray не настроен")
    @staticmethod
    def remove_user(_name): raise RuntimeError("Модуль Xray не настроен")
    @staticmethod
    def block_user(_name): raise RuntimeError("Модуль Xray не настроен")
    @staticmethod
    def unblock_user(_name): raise RuntimeError("Модуль Xray не настроен")


xray_users = DisabledXrayAdapter()
if settings.module("xray"):
    try:
        sys.path.insert(0, settings.path("xray_module_path"))
        import xray_users as _xray_users
        xray_users = _xray_users
    except Exception as exc:
        print(f"Xray adapter disabled: {exc}", file=sys.stderr)

app = FastAPI(title=settings.get("product_name", "VPN Control"), docs_url=None, redoc_url=None)


def require_module(name: str):
    if not settings.module(name):
        raise HTTPException(status_code=404, detail=f"Модуль {name} отключён")

# === MTPROXY CONFIG ===
MTPROXY_USERS_FILE = settings.path("mtproxy_users")
PROXY_REQUESTS_DB = settings.path("requests_db")
MTPROXY_HOST = settings.get("mtproxy.host") or settings.get("public_host", "")
MTPROXY_PORT = int(settings.get("mtproxy.port", 2443))
BOT_TOKEN = os.getenv(settings.get("telegram.bot_token_env", "BOT_TOKEN"))
ADMIN_TG_ID = os.getenv(settings.get("telegram.admin_id_env", "TELEGRAM_USER_ID"))

import json as _json_proxy

def _init_requests_db():
    Path(PROXY_REQUESTS_DB).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS proxy_requests (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                tg_username TEXT,
                phone TEXT,
                referred_by TEXT,
                status TEXT DEFAULT 'pending',
                socks_username TEXT,
                socks_password TEXT,
                mtproxy_secret TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        try:
            conn.execute("ALTER TABLE proxy_requests ADD COLUMN mtproxy_secret TEXT")
        except Exception:
            pass

_init_requests_db()


def _load_mtproxy_users() -> dict:
    try:
        with open(MTPROXY_USERS_FILE) as f:
            return _json_proxy.load(f)
    except Exception:
        return {}


def _save_mtproxy_users(users: dict):
    with open(MTPROXY_USERS_FILE, "w") as f:
        _json_proxy.dump(users, f, indent=2)
    subprocess.run(["systemctl", "kill", "-s", "SIGUSR2", "mtproxy.service"], check=False)


def _do_approve(req_id: str) -> dict:
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        row = conn.execute(
            "SELECT name, status FROM proxy_requests WHERE id = ?", (req_id,)
        ).fetchone()
    if not row:
        raise ValueError("Заявка не найдена")
    name, status = row
    if status != "pending":
        raise ValueError(f"Заявка уже обработана: {status}")

    safe = _re_proxy.sub(r"[^a-zA-Z0-9]", "", name)[:10].lower() or "user"
    username = f"{safe}_{secrets.token_hex(3)}"
    mtproxy_secret = secrets.token_hex(16)

    users = _load_mtproxy_users()
    users[username] = mtproxy_secret
    _save_mtproxy_users(users)

    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        conn.execute(
            "UPDATE proxy_requests SET status='approved', socks_username=?, mtproxy_secret=? WHERE id=?",
            (username, mtproxy_secret, req_id)
        )
    return {"username": username, "mtproxy_secret": mtproxy_secret}


def _do_reject(req_id: str):
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        conn.execute("UPDATE proxy_requests SET status='rejected' WHERE id=?", (req_id,))


# === AUTH ===
ADMIN_LOGIN = os.getenv("PANEL_LOGIN", "admin")
ADMIN_PASSWORD = os.getenv("PANEL_PASSWORD", "")  # legacy only
ADMIN_PASSWORD_HASH = os.getenv("PANEL_PASSWORD_HASH", "")
COOKIE_SECURE = bool(settings.get("secure_cookies", True))
sessions: dict[str, tuple[str, float]] = {}  # token -> (login, expires_at)
login_attempts: dict[str, list[float]] = {}


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password: str) -> bool:
    if ADMIN_PASSWORD_HASH:
        try:
            scheme, iterations, salt, expected = ADMIN_PASSWORD_HASH.split("$", 3)
            if scheme != "pbkdf2_sha256":
                return False
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode(), bytes.fromhex(salt), int(iterations)
            ).hex()
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False
    return bool(ADMIN_PASSWORD) and hmac.compare_digest(
        hash_password(password), hash_password(ADMIN_PASSWORD)
    )


def get_current_user(request: Request):
    token = request.cookies.get("session")
    session = sessions.get(token or "")
    if not session or session[1] < time.time():
        if token:
            sessions.pop(token, None)
        raise HTTPException(status_code=401, detail="Unauthorized")
    return session[0]


# === AUTH ENDPOINTS ===
class LoginData(BaseModel):
    login: str
    password: str


@app.post("/api/login")
def login(data: LoginData, response: Response, request: Request):
    client = request.client.host if request.client else "unknown"
    now = time.time()
    recent = [stamp for stamp in login_attempts.get(client, []) if now - stamp < 300]
    if len(recent) >= 10:
        raise HTTPException(status_code=429, detail="Слишком много попыток. Повторите позже")
    if data.login != ADMIN_LOGIN or not verify_password(data.password):
        recent.append(now)
        login_attempts[client] = recent
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    login_attempts.pop(client, None)
    token = secrets.token_hex(32)
    sessions[token] = (data.login, now + 86400)
    response.set_cookie(
        "session", token, httponly=True, secure=COOKIE_SECURE,
        samesite="lax", max_age=86400, path="/"
    )
    return {"ok": True}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get("session")
    if token in sessions:
        del sessions[token]
    response.delete_cookie("session", path="/")
    return {"ok": True}


# === TELEGRAM MINI APP AUTH ===
INITDATA_TTL = 86400  # 24h


def _verify_tg_init_data(init_data: str, bot_token: str):
    try:
        parsed = dict(_url_proxy.parse_qsl(init_data, strict_parsing=True))
    except ValueError:
        return None
    received_hash = parsed.pop("hash", None)
    if not received_hash:
        return None
    data_check_string = "\n".join(f"{k}={parsed[k]}" for k in sorted(parsed.keys()))
    secret_key = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    calc = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc, received_hash):
        return None
    try:
        auth_date = int(parsed.get("auth_date", "0"))
    except ValueError:
        return None
    if auth_date == 0 or (time.time() - auth_date) > INITDATA_TTL:
        return None
    return parsed


class TgLoginData(BaseModel):
    init_data: str


@app.post("/api/tg-login")
def tg_login(data: TgLoginData, response: Response):
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN not set")
    if not ADMIN_TG_ID:
        raise HTTPException(status_code=500, detail="TELEGRAM_USER_ID not set")
    parsed = _verify_tg_init_data(data.init_data, BOT_TOKEN)
    if not parsed:
        raise HTTPException(status_code=401, detail="initData invalid or stale")
    user_json = parsed.get("user")
    if not user_json:
        raise HTTPException(status_code=401, detail="no user in initData")
    try:
        user = _json_proxy.loads(user_json)
    except Exception:
        raise HTTPException(status_code=401, detail="bad user json")
    uid = user.get("id")
    if str(uid) != str(ADMIN_TG_ID):
        raise HTTPException(status_code=403, detail="not authorized")
    token = secrets.token_hex(32)
    sessions[token] = (f"tg:{uid}", time.time() + 86400)
    response.set_cookie("session", token, httponly=True, max_age=86400, samesite="none", secure=True)
    return {"ok": True, "user_id": uid}


# === STATS ===
@app.get("/healthz")
def healthz():
    return {"ok": True, "product": settings.get("product_name", "VPN Control")}


@app.get("/api/config")
def public_config():
    return settings.public()


@app.get("/api/stats")
def get_stats(user=Depends(get_current_user)):
    # Uptime
    uptime_raw = open("/proc/uptime").read().split()[0]
    uptime_seconds = int(float(uptime_raw))
    days = uptime_seconds // 86400
    hours = (uptime_seconds % 86400) // 3600
    minutes = (uptime_seconds % 3600) // 60
    uptime = f"{days}д {hours}ч {minutes}м"

    # RAM
    meminfo = {}
    for line in open("/proc/meminfo").readlines():
        key, val = line.split(":")[0], line.split(":")[1].strip().split()[0]
        meminfo[key] = int(val)
    mem_total = meminfo["MemTotal"] // 1024
    mem_free = (meminfo["MemFree"] + meminfo["Buffers"] + meminfo.get("Cached", 0)) // 1024
    mem_used = mem_total - mem_free

    # Disk
    df = subprocess.run(["df", "-BM", "/"], capture_output=True, text=True).stdout.splitlines()[1].split()
    disk_total = int(df[1].replace("M", ""))
    disk_used = int(df[2].replace("M", ""))
    disk_free = int(df[3].replace("M", ""))

    # Load average
    load = open("/proc/loadavg").read().split()[:3]

    return {
        "uptime": uptime,
        "mem_total": mem_total,
        "mem_used": mem_used,
        "mem_free": mem_free,
        "disk_total": disk_total // 1024,
        "disk_used": disk_used // 1024,
        "disk_free": disk_free // 1024,
        "load": " ".join(load),
    }


# === CLIENTS ===
def get_openvpn_clients():
    if not settings.module("openvpn"):
        return []
    try:
        files = glob.glob(settings.path("openvpn_cert_glob"))
        clients = [os.path.basename(f).replace(".crt", "") for f in files
                   if "antizapret-server" not in f]
        return sorted(clients)
    except Exception:
        return []


def get_wireguard_clients():
    if not settings.module("wireguard"):
        return []
    try:
        clients = set()
        for config in settings.get("paths.wireguard_configs", []):
            path = Path(config)
            if not path.exists():
                continue
            pending_name = ""
            for line in path.read_text(errors="replace").splitlines():
                if line.startswith("# Client"):
                    name = line.split("=", 1)[-1].strip() if "=" in line else line[8:].strip(" :-")
                    if name:
                        clients.add(name)
                        pending_name = name
                elif line.strip().startswith("PublicKey") and not pending_name:
                    public_key = line.split("=", 1)[-1].strip()
                    if public_key:
                        clients.add("peer-" + hashlib.sha256(public_key.encode()).hexdigest()[:8])
                elif line.strip() == "[Peer]":
                    pending_name = ""
        return sorted(clients)
    except Exception:
        return []


@app.get("/api/clients")
def list_clients(user=Depends(get_current_user)):
    return {
        "openvpn": get_openvpn_clients(),
        "wireguard": get_wireguard_clients(),
        "xray": xray_users.list_users()
    }


class ClientData(BaseModel):
    name: str
    protocol: str = "openvpn"


@app.post("/api/clients")
def create_client(data: ClientData, user=Depends(get_current_user)):
    import re
    if data.protocol in ("openvpn", "wireguard"):
        require_module(data.protocol)
    if not settings.module("client_management"):
        raise HTTPException(status_code=503, detail="Управление клиентами отключено")
    if not re.match(r'^[a-zA-Z0-9_-]{1,32}$', data.name):
        raise HTTPException(status_code=400, detail="Недопустимое имя клиента")
    cmd_map = {"openvpn": "1", "wireguard": "4", "amnezia": "4"}
    cmd_num = cmd_map.get(data.protocol, "1")
    client_script = settings.path("client_script")
    if not client_script or not os.path.isfile(client_script) or not os.access(client_script, os.X_OK):
        raise HTTPException(status_code=503, detail="Скрипт управления клиентами не настроен")
    args = [client_script, cmd_num, data.name]
    if data.protocol == "openvpn":
        args.append("3650")
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode != 0:
        raise HTTPException(status_code=500, detail=result.stderr or "Ошибка создания клиента")
    return {"ok": True, "name": data.name}


@app.delete("/api/clients/{protocol}/{name}")
def delete_client(protocol: str, name: str, user=Depends(get_current_user)):
    import re
    if protocol in ("openvpn", "wireguard"):
        require_module(protocol)
    if not settings.module("client_management"):
        raise HTTPException(status_code=503, detail="Управление клиентами отключено")
    if not re.match(r'^[a-zA-Z0-9_-]{1,32}$', name):
        raise HTTPException(status_code=400, detail="Недопустимое имя")
    cmd_map = {"openvpn": "2", "wireguard": "5", "amnezia": "5"}
    cmd_num = cmd_map.get(protocol, "2")
    client_script = settings.path("client_script")
    if not client_script or not os.path.isfile(client_script) or not os.access(client_script, os.X_OK):
        raise HTTPException(status_code=503, detail="Скрипт управления клиентами не настроен")
    result = subprocess.run([client_script, cmd_num, name],
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise HTTPException(status_code=500, detail=result.stderr or "Ошибка удаления")
    return {"ok": True}


class XrayClientData(BaseModel):
    name: str
    vpn_type: str = "antizapret"


@app.post("/api/clients/xray")
def create_xray_client(data: XrayClientData, user=Depends(get_current_user)):
    require_module("xray")
    import re
    if not re.match(r'^[a-zA-Z0-9_-]{1,32}$', data.name):
        raise HTTPException(status_code=400, detail="Недопустимое имя клиента")
    try:
        vless_url = xray_users.add_user(data.name, data.vpn_type)
        return {"ok": True, "name": data.name, "vless_url": vless_url}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/clients/xray/{name}")
def delete_xray_client(name: str, user=Depends(get_current_user)):
    require_module("xray")
    try:
        xray_users.remove_user(name)
        return {"ok": True}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/clients/xray/{name}/vless-url")
def get_xray_vless_url(name: str, user=Depends(get_current_user)):
    require_module("xray")
    u = xray_users.get_user(name)
    if not u:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    return {"vless_url": xray_users.make_vless_url(u["uuid"], u["name"])}


@app.get("/api/xray/stats")
def get_xray_stats(user=Depends(get_current_user)):
    if not settings.module("xray"):
        return []
    return xray_users.get_user_stats()



@app.post("/api/clients/xray/{name}/block")
def block_xray_client(name: str, user=Depends(get_current_user)):
    require_module("xray")
    try:
        xray_users.block_user(name)
        return {"ok": True}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/clients/xray/{name}/unblock")
def unblock_xray_client(name: str, user=Depends(get_current_user)):
    require_module("xray")
    try:
        xray_users.unblock_user(name)
        return {"ok": True}
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.get("/api/clients/{protocol}/{name}/download")
def download_config(protocol: str, name: str, user=Depends(get_current_user)):
    import re
    if not re.match(r'^[a-zA-Z0-9_-]{1,32}$', name):
        raise HTTPException(status_code=400, detail="Недопустимое имя")
    ext = ".ovpn" if protocol == "openvpn" else ".conf"
    config_root = settings.path("client_config_root")
    files = glob.glob(os.path.join(config_root, "**", f"*{name}*{ext}"), recursive=True)
    if not files:
        raise HTTPException(status_code=404, detail="Файл конфига не найден")
    files.sort(key=lambda p: (ext == ".ovpn" and "-tcp.ovpn" not in p, -os.path.getmtime(p), p))
    return FileResponse(files[0], filename=os.path.basename(files[0]))



# === TRAFFIC ===
@app.get("/api/traffic")
def get_traffic(user=Depends(get_current_user)):
    interfaces = {}
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            parts = line.split(":")
            if len(parts) < 2:
                continue
            iface = parts[0].strip()
            if iface == "lo":
                continue
            stats = parts[1].split()
            interfaces[iface] = {
                "rx": int(stats[0]),
                "tx": int(stats[8])
            }
    return interfaces


# === CPU ===
import time as _time

@app.get("/api/cpu")
def get_cpu(user=Depends(get_current_user)):
    def read_stat():
        with open("/proc/stat") as f:
            parts = f.readline().split()[1:]
        vals = list(map(int, parts))
        idle = vals[3] + vals[4]
        return idle, sum(vals)
    i1, t1 = read_stat()
    _time.sleep(0.2)
    i2, t2 = read_stat()
    usage = round(100.0 * (1 - (i2-i1)/(t2-t1)), 1) if (t2-t1) else 0.0
    return {"usage": usage}


# === ERROR CENTER (read-only journal aggregation) ===
ERROR_UNITS = {
    str(label): str(unit)
    for label, unit in settings.get("services", {}).items()
    if unit
}


@app.get("/api/errors")
def get_errors(hours: int = 24, user=Depends(get_current_user)):
    """Return warning/error journal events without changing service state."""
    hours = max(1, min(hours, 168))
    unit_args = []
    for unit in ERROR_UNITS.values():
        unit_args.extend(["-u", unit])

    proc = subprocess.run(
        [
            "journalctl", "--since", f"-{hours} hours", "-p", "warning",
            "--no-pager", "--output=json", "-n", "250", *unit_args,
        ],
        capture_output=True,
        text=True,
        timeout=8,
    )

    unit_labels = {unit: label for label, unit in ERROR_UNITS.items()}
    service_state = {}
    for label, unit in ERROR_UNITS.items():
        state = subprocess.run(
            ["systemctl", "is-active", unit], capture_output=True, text=True, timeout=2
        ).stdout.strip()
        service_state[label] = state or "unknown"

    events = []
    for raw in proc.stdout.splitlines():
        try:
            item = _json_proxy.loads(raw)
        except Exception:
            continue
        priority = int(item.get("PRIORITY", 4))
        unit = item.get("_SYSTEMD_UNIT") or item.get("UNIT") or ""
        service = unit_labels.get(unit, item.get("SYSLOG_IDENTIFIER") or unit or "Система")
        message = str(item.get("MESSAGE", "")).strip()
        if not message:
            continue
        micros = int(item.get("__REALTIME_TIMESTAMP", "0") or 0)
        timestamp = datetime.fromtimestamp(micros / 1_000_000).isoformat() if micros else ""
        severity = "critical" if priority <= 3 else "warning"
        active = service_state.get(service) == "active"
        events.append({
            "id": hashlib.sha1(f"{timestamp}|{service}|{message}".encode()).hexdigest()[:12],
            "timestamp": timestamp,
            "service": service,
            "unit": unit,
            "severity": severity,
            "priority": priority,
            "message": message[:600],
            "status": "resolved" if active else "attention",
        })

    critical = sum(1 for event in events if event["severity"] == "critical")
    warnings = len(events) - critical
    return {
        "period_hours": hours,
        "summary": {
            "total": len(events),
            "critical": critical,
            "warnings": warnings,
            "services_attention": sum(1 for state in service_state.values() if state not in ("active", "inactive")),
        },
        "services": service_state,
        "events": events,
    }


# === ACTIVE CONNECTIONS ===
@app.get("/api/connections")
def get_connections(user=Depends(get_current_user)):
    import time as _t
    conns = []
    # WireGuard
    try:
        r = subprocess.run(["wg", "show", "all", "dump"], capture_output=True, text=True)
        for line in r.stdout.strip().split("\n"):
            p = line.split("\t")
            if len(p) >= 8 and p[3] not in ("(none)", "endpoint"):
                ts = int(p[5]) if p[5].isdigit() else 0
                age = int(_t.time()) - ts if ts else 999999
                if age < 300:
                    conns.append({
                        "proto": "WireGuard", "iface": p[0],
                        "peer": p[1][:20] + "...",
                        "endpoint": p[3], "allowed": p[4],
                        "rx": int(p[6]), "tx": int(p[7]),
                        "since": str(age) + "с назад"
                    })
    except Exception:
        pass
    # OpenVPN new-format status logs
    try:
        for sf in glob.glob(settings.path("openvpn_status_glob")):
            with open(sf) as fh:
                for ln in fh.readlines():
                    if ln.startswith("CLIENT_LIST,"):
                        p = ln.strip().split(",")
                        if len(p) >= 8 and p[1] != "Common Name":
                            conns.append({
                                "proto": "OpenVPN",
                                "iface": os.path.basename(sf).replace("-status.log",""),
                                "peer": p[1],
                                "endpoint": p[2],
                                "allowed": p[3],
                                "rx": int(p[5]) if len(p)>5 and p[5].isdigit() else 0,
                                "tx": int(p[6]) if len(p)>6 and p[6].isdigit() else 0,
                                "since": p[7] if len(p)>7 else ""
                            })
    except Exception:
        pass
    # Xray XHTTP — активные TCP-соединения на порту 443
    try:
        r = subprocess.run(["ss", "-tnp", "state", "established"], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            if ":443" not in line or "xray" not in line:
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            peer = parts[4]
            conns.append({
                "proto": "XHTTP",
                "iface": "xhttp-in",
                "peer": peer.rsplit(":", 1)[0],
                "endpoint": peer,
                "allowed": "-",
                "rx": 0,
                "tx": 0,
                "since": "-"
            })
    except Exception:
        pass
    return conns


# === SOCKS5 ===
@app.get("/api/mtproxy/users")
def get_mtproxy_users(user=Depends(get_current_user)):
    require_module("mtproxy")
    users = _load_mtproxy_users()
    result = []
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        rows = conn.execute(
            "SELECT socks_username, name FROM proxy_requests WHERE status='approved' AND mtproxy_secret IS NOT NULL"
        ).fetchall()
    name_map = {r[0]: r[1] for r in rows}
    for username, secret in users.items():
        tg_link = f"https://t.me/proxy?server={MTPROXY_HOST}&port={MTPROXY_PORT}&secret=dd{secret}"
        result.append({
            "username": username,
            "display_name": name_map.get(username, username),
            "tg_link": tg_link,
        })
    return result


@app.delete("/api/mtproxy/users/{username}")
def revoke_mtproxy_user(username: str, user=Depends(get_current_user)):
    require_module("mtproxy")
    users = _load_mtproxy_users()
    if username not in users:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    del users[username]
    _save_mtproxy_users(users)
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        conn.execute("UPDATE proxy_requests SET status='revoked' WHERE socks_username=?", (username,))
    return {"ok": True}


# === LOGS SSE ===


# === LOGS SSE ===
from fastapi.responses import StreamingResponse
import asyncio

@app.get("/api/logs")
async def stream_logs(request: Request, service: str = "antizapret", user=Depends(get_current_user)):
    svc_map = {
        "antizapret": ["-u", "antizapret", "-u", "openvpn-server@antizapret-tcp", "-u", "openvpn-server@antizapret-udp"],
        "vpn": ["-u", "openvpn-server@vpn-tcp", "-u", "openvpn-server@vpn-udp"],
        "all": ["-u", "antizapret", "-u", "openvpn-server@antizapret-tcp", "-u", "openvpn-server@antizapret-udp", "-u", "openvpn-server@vpn-tcp"],
        "socks5": ["-u", "microsocks.service"],
        "mtproxy": ["-u", "mtproxy.service"],
        "xray": ["-u", "xray.service"],
    }
    units = svc_map.get(service, svc_map["antizapret"])

    async def gen():
        proc = await asyncio.create_subprocess_exec(
            "journalctl", "-f", "-n", "80", "--no-pager", "--output=short-iso", *units,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
        )
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    line = await asyncio.wait_for(proc.stdout.readline(), timeout=10.0)
                    if line:
                        text = line.decode("utf-8", errors="replace").rstrip()
                        import json
                        yield f"data: {json.dumps(text)}\n\n"
                except asyncio.TimeoutError:
                    yield "data: \"\"\n\n"
        finally:
            try: proc.terminate()
            except Exception: pass

    return StreamingResponse(gen(), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# === CONFIG TEXT (for QR) ===
@app.get("/api/clients/{protocol}/{name}/config-text")
def get_config_text(protocol: str, name: str, user=Depends(get_current_user)):
    import re
    if not re.match(r"^[a-zA-Z0-9_-]{1,32}$", name):
        raise HTTPException(status_code=400, detail="Bad name")
    ext = ".conf" if protocol == "wireguard" else ".ovpn"
    config_root = settings.path("client_config_root")
    files = glob.glob(os.path.join(config_root, "**", f"*{name}*{ext}"), recursive=True)
    if not files:
        raise HTTPException(status_code=404, detail="Config not found")
    with open(files[0]) as f:
        return {"content": f.read()}

# === STATIC + SPA ===
# === LAMPAC ===
import json as _json
import re as _re

LAMPAC_INIT_CONF = settings.path("lampac_config")
LAMPAC_NAMES_FILE = settings.path("lampac_names")

def _read_lampac():
    try:
        with open(LAMPAC_INIT_CONF) as f:
            return _json.load(f)
    except Exception:
        return {"accsdb": {"enable": True, "accounts": {}}}

def _write_lampac(conf):
    with open(LAMPAC_INIT_CONF, "w") as f:
        _json.dump(conf, f, indent=2, ensure_ascii=False)

def _read_names() -> dict:
    try:
        with open(LAMPAC_NAMES_FILE) as f:
            return _json.load(f)
    except Exception:
        return {}

def _write_names(names: dict):
    Path(LAMPAC_NAMES_FILE).parent.mkdir(parents=True, exist_ok=True)
    with open(LAMPAC_NAMES_FILE, "w") as f:
        _json.dump(names, f, indent=2, ensure_ascii=False)

@app.get("/api/lampac/uids")
def get_lampac_uids(user=Depends(get_current_user)):
    accounts = _read_lampac().get("accsdb", {}).get("accounts", {})
    names = _read_names()
    return {"uids": [{"uid": uid, "name": names.get(uid, "")} for uid in accounts.keys()]}

class UidData(BaseModel):
    uid: str
    name: str = ""

@app.post("/api/lampac/uids")
def add_lampac_uid(data: UidData, user=Depends(get_current_user)):
    if not settings.module("lampac"):
        raise HTTPException(status_code=503, detail="Модуль Lampac отключён")
    if not _re.match(r"^[a-zA-Z0-9_-]{1,32}$", data.uid):
        raise HTTPException(status_code=400, detail="Недопустимый uid")
    conf = _read_lampac()
    conf.setdefault("accsdb", {})["enable"] = True
    conf["accsdb"].setdefault("accounts", {})[data.uid] = "2040-01-01T00:00:00"
    _write_lampac(conf)
    if data.name:
        names = _read_names()
        names[data.uid] = data.name
        _write_names(names)
    subprocess.run(["systemctl", "restart", settings.get("services.Lampac", "lampac.service")], check=False)
    return {"ok": True}

@app.put("/api/lampac/uids/{uid}/name")
def rename_lampac_uid(uid: str, data: UidData, user=Depends(get_current_user)):
    if not settings.module("lampac"):
        raise HTTPException(status_code=503, detail="Модуль Lampac отключён")
    if not _re.match(r"^[a-zA-Z0-9_-]{1,32}$", uid):
        raise HTTPException(status_code=400, detail="Недопустимый uid")
    names = _read_names()
    if data.name:
        names[uid] = data.name
    else:
        names.pop(uid, None)
    _write_names(names)
    return {"ok": True}

@app.delete("/api/lampac/uids/{uid}")
def delete_lampac_uid(uid: str, user=Depends(get_current_user)):
    if not settings.module("lampac"):
        raise HTTPException(status_code=503, detail="Модуль Lampac отключён")
    if not _re.match(r"^[a-zA-Z0-9_-]{1,32}$", uid):
        raise HTTPException(status_code=400, detail="Недопустимый uid")
    conf = _read_lampac()
    conf.get("accsdb", {}).get("accounts", {}).pop(uid, None)
    _write_lampac(conf)
    names = _read_names()
    names.pop(uid, None)
    _write_names(names)
    subprocess.run(["systemctl", "restart", settings.get("services.Lampac", "lampac.service")], check=False)
    return {"ok": True}


# === SOCKS5 PROXY REQUESTS (public) ===

_REQUEST_FORM_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Запрос доступа к MTProxy</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root {
    --bg-color: #f8fafc;
    --card-bg: #ffffff;
    --border-color: #e5e7eb;
    --primary-color: #f97316;
    --primary-hover: #ea580c;
    --text-primary: #111827;
    --text-secondary: #64748b;
    --radius: 12px;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: 'Inter', sans-serif;
    background: var(--bg-color);
    color: var(--text-primary);
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background: radial-gradient(circle at top right, rgba(249,115,22,0.14), transparent 34%), linear-gradient(135deg, #ffffff 0%, #fff7ed 100%);
  }
  .box {
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 20px;
    padding: 48px 40px;
    width: 440px;
    max-width: 90vw;
    box-shadow: 0 24px 60px rgba(15, 23, 42, 0.10);
  }
  h1 { font-size: 24px; font-weight: 700; color: #111827; margin-bottom: 8px; letter-spacing: -0.025em; }
  .sub { color: var(--text-secondary); font-size: 15px; margin-bottom: 32px; }
  .field { margin-bottom: 20px; }
  label { display: block; font-size: 14px; font-weight: 500; color: var(--text-secondary); margin-bottom: 8px; }
  input {
    width: 100%;
    background: #ffffff;
    border: 1px solid var(--border-color);
    border-radius: var(--radius);
    padding: 12px 16px;
    color: #111827;
    font-size: 14px;
    outline: none;
    transition: all .2s;
  }
  input:focus {
    border-color: var(--primary-color);
    box-shadow: 0 0 0 3px rgba(249, 115, 22, 0.16);
  }
  .req { color: var(--primary-color); }
  button {
    width: 100%;
    padding: 14px;
    background: var(--primary-color);
    color: #ffffff;
    border: none;
    border-radius: var(--radius);
    font-size: 16px;
    font-weight: 600;
    cursor: pointer;
    margin-top: 12px;
    transition: all .2s;
  }
  button:hover { background: var(--primary-hover); transform: translateY(-1px); }
  button:disabled { background: #e5e7eb; cursor: not-allowed; transform: none; color: #71717a; }
  .msg { text-align: center; font-size: 14px; margin-top: 20px; font-weight: 500; }
  .err { color: #ef4444; }
</style>
</head>
<body>
<div class="box">
  <h1>MTProxy Access</h1>
  <p class="sub">Заполните форму для получения доступа. Заявки проверяются вручную.</p>
  <form id="form">
    <div class="field"><label>Ваше имя <span class="req">*</span></label><input name="name" placeholder="Иван Иванов" required></div>
    <div class="field"><label>Telegram username</label><input name="tg_username" placeholder="@username"></div>
    <div class="field"><label>Номер телефона</label><input name="phone" placeholder="+7 900 000 00 00"></div>
    <div class="field"><label>От кого узнали</label><input name="referred_by" placeholder="Друг, коллега..."></div>
    <button type="submit" id="btn">Отправить заявку</button>
    <div class="msg" id="msg"></div>
  </form>
</div>
<script>
document.getElementById('form').onsubmit = async e => {
  e.preventDefault();
  const btn = document.getElementById('btn');
  const msg = document.getElementById('msg');
  btn.disabled = true; btn.textContent = 'Отправка...';
  const fd = new FormData(e.target);
  const data = Object.fromEntries(fd.entries());
  try {
    const r = await fetch('/api/proxy-requests', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(data)});
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || 'Ошибка');
    window.location.href = '/access/' + j.request_id;
  } catch(err) {
    msg.className = 'msg err'; msg.textContent = err.message;
    btn.disabled = false; btn.textContent = 'Отправить заявку';
  }
};
</script>
</body>
</html>"""

_STATUS_HTML = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Статус заявки</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono&display=swap" rel="stylesheet">
<style>
  :root {
    --bg-color: #f8fafc;
    --card-bg: #ffffff;
    --border-color: #e5e7eb;
    --primary-color: #f97316;
    --text-primary: #111827;
    --text-secondary: #64748b;
    --radius: 12px;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: 'Inter', sans-serif;
    background: var(--bg-color);
    color: var(--text-primary);
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background: radial-gradient(circle at top right, rgba(249,115,22,0.14), transparent 34%), linear-gradient(135deg, #ffffff 0%, #fff7ed 100%);
  }
  .box {
    background: var(--card-bg);
    border: 1px solid var(--border-color);
    border-radius: 20px;
    padding: 48px 40px;
    width: 440px;
    max-width: 90vw;
    text-align: center;
    box-shadow: 0 24px 60px rgba(15, 23, 42, 0.10);
  }
  h1 { font-size: 22px; font-weight: 700; color: #111827; margin-bottom: 12px; letter-spacing: -0.025em; }
  .icon { font-size: 56px; margin-bottom: 24px; }
  .sub { color: var(--text-secondary); font-size: 15px; margin-bottom: 32px; line-height: 1.5; }
  .creds { background: #fff7ed; border: 1px solid var(--border-color); border-radius: 16px; padding: 24px; text-align: left; }
  .cred-row { margin-bottom: 16px; }
  .cred-row:last-child { margin-bottom: 0; }
  .cred-label { color: #71717a; font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 6px; display: block; }
  .cred-val {
    display: block; width: 100%; background: #ffffff; border: 1px solid var(--border-color); border-radius: 8px;
    padding: 10px 14px; color: var(--primary-color); font-family: 'JetBrains Mono', monospace; font-size: 13px;
    cursor: pointer; transition: all .2s; word-break: break-all;
  }
  .cred-val:hover { border-color: var(--primary-color); }
  .copied { color: var(--primary-color); font-size: 12px; margin-top: 12px; font-weight: 500; }
  .spinner {
    display: inline-block; width: 40px; height: 40px; border: 4px solid #fed7aa;
    border-top-color: var(--primary-color); border-radius: 50%; animation: spin 1s cubic-bezier(0.5, 0, 0.5, 1) infinite;
    margin-bottom: 24px;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .tg-btn {
    display: block; width: 100%; padding: 14px; background: #f97316; color: #ffffff;
    border: none; border-radius: var(--radius); font-size: 16px; font-weight: 600;
    cursor: pointer; text-align: center; text-decoration: none; margin-bottom: 24px;
    transition: all .2s;
  }
  .tg-btn:hover { background: #ea580c; transform: translateY(-1px); }
</style>
</head>
<body>
<div class="box" id="box">
  <div class="spinner"></div>
  <h1>Заявка на рассмотрении</h1>
  <p class="sub">Мы проверяем ваши данные. Это обычно занимает от нескольких минут до часа. Страница обновится сама.</p>
</div>
<script>
const id = location.pathname.split('/').pop();
async function poll() {
  try {
    const r = await fetch('/api/proxy-requests/status/' + id);
    const j = await r.json();
    if (j.status === 'approved') {
      document.getElementById('box').innerHTML = `
        <div class="icon">✅</div>
        <h1>Доступ одобрен</h1>
        <p class="sub">MTProxy готов к использованию. Нажмите кнопку ниже, чтобы добавить его в Telegram.</p>
        <a href="${j.tg_link}" class="tg-btn">Добавить в Telegram</a>
        <div class="creds">
          <div class="cred-row">
            <span class="cred-label">Секрет (для ручной настройки)</span>
            <span class="cred-val" onclick="copy(this)">dd${j.mtproxy_secret}</span>
          </div>
        </div>
        <p class="copied" id="copy-msg">Нажмите на секрет, чтобы скопировать</p>`;
    } else if (j.status === 'rejected') {
      document.getElementById('box').innerHTML = '<div class="icon">❌</div><h1>Заявка отклонена</h1><p class="sub">К сожалению, мы не смогли одобрить ваш доступ. Свяжитесь с администратором для уточнения причин.</p>';
    } else {
      setTimeout(poll, 5000);
    }
  } catch(e) { setTimeout(poll, 8000); }
}
function copy(el) {
  navigator.clipboard.writeText(el.textContent).then(() => {
    document.getElementById('copy-msg').textContent = 'Скопировано!';
    el.style.borderColor = 'var(--primary-color)';
    setTimeout(() => {
      document.getElementById('copy-msg').textContent = 'Нажмите на секрет, чтобы скопировать';
      el.style.borderColor = '';
    }, 2000);
  });
}
poll();
</script>
</body>
</html>"""


@app.get("/access", response_class=HTMLResponse)
def proxy_request_form():
    require_module("mtproxy")
    return _REQUEST_FORM_HTML


@app.get("/access/{req_id}", response_class=HTMLResponse)
def proxy_request_status_page(req_id: str):
    require_module("mtproxy")
    return _STATUS_HTML


class ProxyRequestData(BaseModel):
    name: str
    tg_username: str = ""
    phone: str = ""
    referred_by: str = ""


@app.post("/api/proxy-requests")
async def submit_proxy_request(data: ProxyRequestData):
    require_module("mtproxy")
    if not data.name.strip():
        raise HTTPException(status_code=400, detail="Имя обязательно")
    req_id = secrets.token_hex(16)
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        conn.execute(
            "INSERT INTO proxy_requests (id, name, tg_username, phone, referred_by) VALUES (?, ?, ?, ?, ?)",
            (req_id, data.name.strip(), data.tg_username.strip(), data.phone.strip(), data.referred_by.strip())
        )
    # Notify admin via Telegram
    if BOT_TOKEN and ADMIN_TG_ID:
        text = (
            f"🔔 *Новая заявка на MTProxy*\n\n"
            f"👤 Имя: {data.name}\n"
            f"📱 Telegram: {data.tg_username or '—'}\n"
            f"📞 Телефон: {data.phone or '—'}\n"
            f"👥 От кого: {data.referred_by or '—'}"
        )
        buttons = {"inline_keyboard": [[
            {"text": "✅ Разрешить", "callback_data": f"mtproxy:approve:{req_id}"},
            {"text": "❌ Отклонить", "callback_data": f"mtproxy:reject:{req_id}"}
        ]]}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                await client.post(
                    f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
                    json={"chat_id": ADMIN_TG_ID, "text": text, "parse_mode": "Markdown", "reply_markup": buttons}
                )
        except Exception:
            pass
    return {"request_id": req_id}


@app.get("/api/proxy-requests/status/{req_id}")
def get_proxy_request_status(req_id: str):
    require_module("mtproxy")
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        row = conn.execute(
            "SELECT status, socks_username, mtproxy_secret FROM proxy_requests WHERE id = ?", (req_id,)
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Заявка не найдена")
    status, username, mtproxy_secret = row
    result: dict = {"status": status}
    if status == "approved" and mtproxy_secret:
        tg_link = f"https://t.me/proxy?server={MTPROXY_HOST}&port={MTPROXY_PORT}&secret=dd{mtproxy_secret}"
        result.update({"tg_link": tg_link, "mtproxy_secret": mtproxy_secret, "username": username})
    return result


@app.get("/api/proxy-requests")
def list_proxy_requests(user=Depends(get_current_user)):
    require_module("mtproxy")
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        rows = conn.execute(
            "SELECT id, name, tg_username, phone, referred_by, status, socks_username, mtproxy_secret, created_at "
            "FROM proxy_requests ORDER BY created_at DESC"
        ).fetchall()
    result = []
    for r in rows:
        entry = {"id": r[0], "name": r[1], "tg_username": r[2], "phone": r[3],
                 "referred_by": r[4], "status": r[5], "username": r[6], "created_at": r[8]}
        if r[7]:
            entry["tg_link"] = f"https://t.me/proxy?server={MTPROXY_HOST}&port={MTPROXY_PORT}&secret=dd{r[7]}"
        result.append(entry)
    return result


@app.post("/api/proxy-requests/{req_id}/approve")
def approve_proxy_request(req_id: str, user=Depends(get_current_user)):
    require_module("mtproxy")
    try:
        creds = _do_approve(req_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, **creds}


@app.post("/api/proxy-requests/{req_id}/reject")
def reject_proxy_request(req_id: str, user=Depends(get_current_user)):
    require_module("mtproxy")
    _do_reject(req_id)
    return {"ok": True}


@app.delete("/api/proxy-requests/{req_id}")
def delete_proxy_request(req_id: str, user=Depends(get_current_user)):
    require_module("mtproxy")
    with sqlite3.connect(PROXY_REQUESTS_DB) as conn:
        conn.execute("DELETE FROM proxy_requests WHERE id = ?", (req_id,))
    return {"ok": True}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/{full_path:path}", response_class=HTMLResponse)
def spa(full_path: str):
    with (STATIC_DIR / "index.html").open(encoding="utf-8") as f:
        return f.read()
