#!/usr/bin/env python3
"""ovpn-proxy-manager: web UI + Docker orchestration for .ovpn profiles."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from email.parser import BytesParser
from email.policy import default as email_policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from docker_api import DockerClient, DockerError
from ovpn import MAX_SIZE, OvpnValidationError, validate_ovpn
from store import (
    ID_RE,
    NoPortAvailable,
    ProfileStore,
    allocate_port,
    new_profile_id,
)

PROXY_PORT = 8888
TUNNEL_PROXY_PORT = f"{PROXY_PORT}/tcp"
CONTAINER_PROFILE_PATH = "/etc/openvpn/profile.ovpn"
LABEL_MANAGER = "ovpn-manager"
LABEL_MANAGER_VALUE = "1"
MAX_BODY = MAX_SIZE + 32 * 1024
MAX_JSON_BODY = 8 * 1024
CSRF_HEADER = "X-Requested-With"
CSRF_VALUE = "ovpn-manager"
SESSION_COOKIE = "ovpn_session"
SESSION_TTL = 8 * 3600
MAX_SESSIONS = 64
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW = 300.0
LOGIN_LOCKOUT = 60.0
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.svg", "image/svg+xml"),
}


class ConfigError(ValueError):
    pass


class BadRequest(ValueError):
    pass


class SessionStore:
    """In-memory admin sessions (idle-expiring opaque tokens)."""

    def __init__(self, ttl: float = SESSION_TTL, max_sessions: int = MAX_SESSIONS):
        self._ttl = ttl
        self._max = max_sessions
        self._sessions: dict[str, float] = {}
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        for token in [t for t, expiry in self._sessions.items() if expiry <= now]:
            del self._sessions[token]

    def create(self) -> str:
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            while len(self._sessions) >= self._max:
                oldest = min(self._sessions, key=self._sessions.get)
                del self._sessions[oldest]
            self._sessions[token] = now + self._ttl
        return token

    def validate(self, token: str) -> bool:
        if not token:
            return False
        now = time.monotonic()
        with self._lock:
            expiry = self._sessions.get(token)
            if expiry is None or expiry <= now:
                self._sessions.pop(token, None)
                return False
            self._sessions[token] = now + self._ttl
            return True

    def revoke(self, token: str) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)


class LoginThrottle:
    """Per-client failed-login lockout."""

    def __init__(
        self,
        max_failures: int = LOGIN_MAX_FAILURES,
        window: float = LOGIN_WINDOW,
        lockout: float = LOGIN_LOCKOUT,
    ):
        self._max = max_failures
        self._window = window
        self._lockout = lockout
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> int:
        now = time.monotonic()
        with self._lock:
            until = self._locked_until.get(key, 0.0)
            if until > now:
                return max(1, int(until - now + 0.999))
            self._locked_until.pop(key, None)
            failures = [t for t in self._failures.get(key, []) if now - t < self._window]
            if failures:
                self._failures[key] = failures
            else:
                self._failures.pop(key, None)
            return 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            failures = [t for t in self._failures.get(key, []) if now - t < self._window]
            failures.append(now)
            if len(failures) >= self._max:
                self._locked_until[key] = now + self._lockout
                self._failures.pop(key, None)
            else:
                self._failures[key] = failures

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)


@dataclass(frozen=True)
class Config:
    admin_user: str
    admin_password: str
    manager_host: str
    manager_port: int
    data_dir: Path
    host_data_dir: Path
    port_min: int
    port_max: int
    tunnel_image: str
    docker_socket: str
    lan_allowed_cidrs: tuple[str, ...] = ()
    public_host: str = ""
    docker: DockerClient | None = None


def load_config(env: dict[str, str]) -> Config:
    admin_user = env.get("ADMIN_USER", "admin")
    if not admin_user or ":" in admin_user or any(c.isspace() for c in admin_user):
        raise ConfigError("ADMIN_USER must be non-empty without ':' or whitespace")
    admin_password = env.get("ADMIN_PASSWORD", "")
    if len(admin_password) < 8:
        raise ConfigError("ADMIN_PASSWORD must be set and at least 8 characters")

    manager_host = env.get("MANAGER_HOST", "127.0.0.1")
    try:
        manager_port = int(env.get("MANAGER_PORT", "18080"))
    except ValueError:
        raise ConfigError("MANAGER_PORT must be an integer") from None
    if not 1 <= manager_port <= 65535:
        raise ConfigError("MANAGER_PORT out of range")

    data_dir = Path(env.get("DATA_DIR", "./data/profiles")).expanduser().resolve()
    raw_host_dir = env.get("HOST_DATA_DIR")
    if raw_host_dir:
        host_data_dir = Path(raw_host_dir).expanduser()
        if not host_data_dir.is_absolute():
            raise ConfigError("HOST_DATA_DIR must be an absolute host path")
        # The manager bind-mounts <HOST_DATA_DIR>/<id>.ovpn, matching DATA_DIR.
    else:
        host_data_dir = data_dir

    try:
        port_min = int(env.get("PORT_MIN", "38000"))
        port_max = int(env.get("PORT_MAX", "38099"))
    except ValueError:
        raise ConfigError("PORT_MIN/PORT_MAX must be integers") from None
    if not (1024 <= port_min <= port_max <= 65535):
        raise ConfigError("PORT_MIN/PORT_MAX must satisfy 1024 <= min <= max <= 65535")

    tunnel_image = env.get("TUNNEL_IMAGE", "ovpn-proxy-manager-tunnel:local")
    docker_socket = env.get("DOCKER_SOCKET", "/var/run/docker.sock")

    lan_cidrs: list[str] = []
    for raw in env.get("LAN_ALLOWED_CIDRS", "").split(","):
        raw = raw.strip()
        if not raw:
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise ConfigError(f"invalid LAN_ALLOWED_CIDRS entry: {raw}") from None
        if network.version != 4:
            raise ConfigError("LAN_ALLOWED_CIDRS supports IPv4 CIDRs only")
        lan_cidrs.append(str(network))
    return Config(
        admin_user=admin_user,
        admin_password=admin_password,
        manager_host=manager_host,
        manager_port=manager_port,
        data_dir=data_dir,
        host_data_dir=host_data_dir,
        port_min=port_min,
        port_max=port_max,
        tunnel_image=tunnel_image,
        docker_socket=docker_socket,
        lan_allowed_cidrs=tuple(lan_cidrs),
        public_host=env.get("PUBLIC_HOST", "").strip(),
    )


def clean_name(raw: str | None, fallback: str) -> str:
    value = raw if raw and raw.strip() else fallback
    value = "".join(ch if ch.isprintable() else " " for ch in value)
    value = " ".join(value.split())
    if not value:
        value = "profile"
    return value[:64]


def _used_ports(containers: list[dict]) -> set[int]:
    used: set[int] = set()
    for container in containers:
        for port in container.get("Ports") or []:
            public = port.get("PublicPort")
            if isinstance(public, int):
                used.add(public)
        labels = container.get("Labels") or {}
        if labels.get(LABEL_MANAGER) == LABEL_MANAGER_VALUE:
            try:
                used.add(int(labels.get("ovpn-port", "")))
            except (TypeError, ValueError):
                pass
    return used


def build_container_spec(
    cfg: Config,
    profile_id: str,
    name: str,
    port: int,
    lan: bool,
    host_profile_path: Path,
    proxy_user: str,
    proxy_pass: str,
    vpn_user: str | None,
    vpn_pass: str | None,
) -> dict:
    env = [
        f"PROXY_PORT={PROXY_PORT}",
        f"PROXY_USER={proxy_user}",
        f"PROXY_PASS={proxy_pass}",
    ]
    if vpn_user is not None:
        env += [f"VPN_USER={vpn_user}", f"VPN_PASS={vpn_pass}"]
    labels = {
        LABEL_MANAGER: LABEL_MANAGER_VALUE,
        "ovpn-id": profile_id,
        "ovpn-name": name,
        "ovpn-port": str(port),
        "ovpn-lan": "1" if lan else "0",
        "ovpn-created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    host_ip = "0.0.0.0" if lan else "127.0.0.1"
    return {
        "Image": cfg.tunnel_image,
        "Env": env,
        "Labels": labels,
        "ExposedPorts": {TUNNEL_PROXY_PORT: {}},
        "HostConfig": {
            "NetworkMode": "bridge",
            "Dns": ["1.1.1.1", "8.8.8.8"],
            "PortBindings": {
                TUNNEL_PROXY_PORT: [{"HostIp": host_ip, "HostPort": str(port)}]
            },
            "Mounts": [
                {
                    "Type": "bind",
                    "Source": str(host_profile_path),
                    "Target": CONTAINER_PROFILE_PATH,
                    "ReadOnly": True,
                }
            ],
            "CapDrop": ["ALL"],
            "CapAdd": ["NET_ADMIN"],
            "Devices": [
                {
                    "PathOnHost": "/dev/net/tun",
                    "PathInContainer": "/dev/net/tun",
                    "CgroupPermissions": "rwm",
                }
            ],
            "ReadonlyRootfs": True,
            "Tmpfs": {
                "/run": "rw,noexec,nosuid,size=8m",
                "/tmp": "rw,noexec,nosuid,size=8m",
            },
            "SecurityOpt": ["no-new-privileges:true"],
            "RestartPolicy": {"Name": "unless-stopped"},
        },
    }


class Manager:
    def __init__(self, cfg: Config, docker, store: ProfileStore):
        self.cfg = cfg
        self.docker = docker
        self.store = store
        self._lock = threading.Lock()

    def list_profiles(self) -> list[dict]:
        containers = self.docker.list_containers(label=f"{LABEL_MANAGER}={LABEL_MANAGER_VALUE}")
        profiles = []
        for container in containers:
            labels = container.get("Labels") or {}
            profile_id = labels.get("ovpn-id", "")
            if not ID_RE.match(profile_id):
                continue
            try:
                port = int(labels["ovpn-port"])
            except (KeyError, TypeError, ValueError):
                continue
            profiles.append(
                {
                    "id": profile_id,
                    "name": labels.get("ovpn-name", ""),
                    "port": port,
                    "status": str(container.get("State", "unknown")).lower(),
                    "lan": labels.get("ovpn-lan") == "1",
                    "created": labels.get("ovpn-created", ""),
                }
            )
        profiles.sort(key=lambda item: (item["created"], item["port"]))
        return profiles

    def create_profile(
        self,
        data: bytes,
        filename: str,
        display_name: str | None,
        vpn_user: str | None,
        vpn_pass: str | None,
        lan: bool,
    ) -> dict:
        profile = validate_ovpn(data)
        if not filename.lower().endswith(".ovpn"):
            raise BadRequest("uploaded file must have a .ovpn extension")
        if profile.auth_user_pass:
            if not vpn_user or not vpn_pass:
                raise BadRequest(
                    "profile uses auth-user-pass; username and password are required"
                )
            for label, value in (("username", vpn_user), ("password", vpn_pass)):
                if len(value) > 256 or any(c in value for c in "\r\n\x00"):
                    raise BadRequest(f"invalid VPN {label}")
        else:
            vpn_user = None
            vpn_pass = None
        if lan and not self.cfg.lan_allowed_cidrs:
            raise BadRequest(
                "LAN publishing disabled: configure LAN_ALLOWED_CIDRS and "
                "install the DOCKER-USER firewall rule first"
            )
        name = clean_name(display_name, filename[:-5])

        with self._lock:
            containers = self.docker.list_containers()
            used = _used_ports(containers)
            port = allocate_port(used, self.cfg.port_min, self.cfg.port_max)
            existing_ids = {
                (c.get("Labels") or {}).get("ovpn-id", "") for c in containers
            }
            profile_id = new_profile_id()
            while profile_id in existing_ids or self.store.exists(profile_id):
                profile_id = new_profile_id()

            proxy_user = "u" + secrets.token_urlsafe(9)
            proxy_pass = secrets.token_urlsafe(24)

            self.store.ensure()
            self.store.write(profile_id, data)
            container_id = None
            try:
                spec = build_container_spec(
                    self.cfg,
                    profile_id,
                    name,
                    port,
                    lan,
                    self.store.host_path(profile_id),
                    proxy_user,
                    proxy_pass,
                    vpn_user,
                    vpn_pass,
                )
                container_id = self.docker.create_container(
                    f"ovpn-{profile_id}", spec
                )
                self.docker.start_container(container_id)
            except BaseException:
                if container_id is not None:
                    try:
                        self.docker.remove_container(container_id, force=True)
                    except DockerError:
                        pass
                self.store.delete(profile_id)
                raise

            return {
                "id": profile_id,
                "name": name,
                "port": port,
                "status": "running",
                "lan": lan,
                "proxy_username": proxy_user,
                "proxy_password": proxy_pass,
            }

    def delete_profile(self, profile_id: str) -> bool:
        if not ID_RE.match(profile_id):
            return False
        with self._lock:
            containers = self.docker.list_containers(
                label=f"{LABEL_MANAGER}={LABEL_MANAGER_VALUE}"
            )
            matches = [
                c
                for c in containers
                if (c.get("Labels") or {}).get("ovpn-id") == profile_id
            ]
            file_exists = self.store.exists(profile_id)
            if not matches and not file_exists:
                return False
            # Container first so the proxy dies before the config disappears.
            for container in matches:
                self.docker.remove_container(container["Id"], force=True)
            self.store.delete(profile_id)
            return True

    def get_credentials(self, profile_id: str) -> dict | None:
        if not ID_RE.match(profile_id):
            return None
        info = self.docker.inspect_container(f"ovpn-{profile_id}")
        if not info:
            return None
        cfg = info.get("Config") or {}
        labels = cfg.get("Labels") or {}
        if labels.get(LABEL_MANAGER) != LABEL_MANAGER_VALUE:
            return None
        env_map: dict[str, str] = {}
        for item in cfg.get("Env") or []:
            if "=" in item:
                k, v = item.split("=", 1)
                env_map[k] = v
        user = env_map.get("PROXY_USER")
        password = env_map.get("PROXY_PASS")
        if not user or not password:
            return None
        try:
            port = int(labels.get("ovpn-port", "0"))
        except ValueError:
            port = 0
        return {
            "id": profile_id,
            "port": port,
            "lan": labels.get("ovpn-lan") == "1",
            "proxy_username": user,
            "proxy_password": password,
        }

    def ping_profile(self, profile_id: str) -> dict | None:
        creds = self.get_credentials(profile_id)
        if not creds or not creds["port"]:
            return None
        token = base64.b64encode(
            f"{creds['proxy_username']}:{creds['proxy_password']}".encode("utf-8")
        ).decode("ascii")
        start = time.monotonic()
        conn = http.client.HTTPConnection("127.0.0.1", creds["port"], timeout=6.0)
        try:
            conn.request(
                "GET",
                "http://1.1.1.1/cdn-cgi/trace",
                headers={
                    "Host": "1.1.1.1",
                    "Proxy-Authorization": f"Basic {token}",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body = resp.read(2048).decode("utf-8", "replace")
            elapsed_ms = int(round((time.monotonic() - start) * 1000))
            if resp.status != 200:
                return {"ok": False, "latency_ms": elapsed_ms, "error": f"HTTP {resp.status}"}
            info: dict[str, str] = {}
            for line in body.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip()
            return {
                "ok": True,
                "latency_ms": elapsed_ms,
                "exit_ip": info.get("ip", ""),
                "country": info.get("loc", ""),
            }
        except Exception as exc:
            elapsed_ms = int(round((time.monotonic() - start) * 1000))
            return {"ok": False, "latency_ms": elapsed_ms, "error": exc.__class__.__name__}
        finally:
            conn.close()

    def reconcile(self) -> int:
        """Remove profile files with no matching manager container."""
        with self._lock:
            containers = self.docker.list_containers(
                label=f"{LABEL_MANAGER}={LABEL_MANAGER_VALUE}"
            )
            live_ids = {
                (c.get("Labels") or {}).get("ovpn-id", "") for c in containers
            }
            removed = 0
            for profile_id in self.store.ids() - live_ids:
                if self.store.delete(profile_id):
                    removed += 1
            return removed


def parse_multipart(content_type: str | None, body: bytes) -> tuple[bytes, str, dict[str, str]]:
    if not content_type:
        raise BadRequest("missing Content-Type")
    if "\r" in content_type or "\n" in content_type:
        raise BadRequest("invalid Content-Type")
    if not content_type.lower().startswith("multipart/form-data"):
        raise BadRequest("expected multipart/form-data")
    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode(
        "latin-1", "strict"
    )
    try:
        message = BytesParser(policy=email_policy).parsebytes(header + body)
    except Exception:
        raise BadRequest("malformed multipart body") from None
    if not message.is_multipart():
        raise BadRequest("malformed multipart body")

    file_bytes: bytes | None = None
    filename = ""
    fields: dict[str, str] = {}
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        payload = part.get_payload(decode=True) or b""
        if name == "file":
            if part.get_filename() is not None:
                filename = part.get_filename() or ""
                file_bytes = payload
        else:
            try:
                fields[name] = payload.decode("utf-8")
            except UnicodeDecodeError:
                raise BadRequest(f"field '{name}' is not valid UTF-8") from None
    if file_bytes is None or not filename:
        raise BadRequest("missing .ovpn file upload")
    return file_bytes, filename, fields


def load_static() -> dict[str, tuple[bytes, str]]:
    out: dict[str, tuple[bytes, str]] = {}
    for url_path, (name, content_type) in STATIC_FILES.items():
        try:
            out[url_path] = ((STATIC_DIR / name).read_bytes(), content_type)
        except OSError as exc:
            raise ConfigError(f"missing static file {name}: {exc}") from None
    return out


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, manager: Manager, config: Config, static: dict):
        self.manager = manager
        self.config = config
        self.static = static
        self.user_digest = hashlib.sha256(config.admin_user.encode("utf-8")).digest()
        self.pass_digest = hashlib.sha256(config.admin_password.encode("utf-8")).digest()
        self.sessions = SessionStore()
        self.throttle = LoginThrottle()
        super().__init__((config.manager_host, config.manager_port), Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "ovpn-proxy-manager"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    server: AppServer

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write(
            "%s %s\n" % (self.log_date_time_string(), fmt % args)
        )

    def _send(
        self,
        status: int,
        body: bytes = b"",
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, status: int, obj, extra_headers: dict[str, str] | None = None) -> None:
        self._send(
            status,
            json.dumps(obj).encode("utf-8"),
            extra_headers=extra_headers,
        )

    def _session_token(self) -> str:
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name == SESSION_COOKIE:
                return value.strip()
        return ""

    def _credentials_ok(self, user: str, password: str) -> bool:
        user_ok = hmac.compare_digest(
            hashlib.sha256(user.encode("utf-8")).digest(), self.server.user_digest
        )
        pass_ok = hmac.compare_digest(
            hashlib.sha256(password.encode("utf-8")).digest(), self.server.pass_digest
        )
        return user_ok and pass_ok

    def _client_ip(self) -> str:
        return self.client_address[0] if self.client_address else "unknown"

    def _parse_basic(self, header: str) -> tuple[str, str] | None:
        if not header.startswith("Basic "):
            return None
        try:
            decoded = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
        except Exception:
            return None
        user, sep, password = decoded.partition(":")
        if not sep:
            return None
        return user, password

    def _require_auth(self) -> bool:
        if self.server.sessions.validate(self._session_token()):
            return True
        header = self.headers.get("Authorization", "")
        if not header:
            # No credentials supplied: plain 401, never counted as a failure.
            self.close_connection = True
            self._json(401, {"error": "authentication required"})
            return False
        client = self._client_ip()
        # Shared lockout for both authentication paths (session login + Basic).
        retry_after = self.server.throttle.retry_after(client)
        if retry_after:
            self.close_connection = True
            self._json(
                429,
                {"error": "too many failed authentication attempts"},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        credentials = self._parse_basic(header)
        if credentials is not None and self._credentials_ok(*credentials):
            self.server.throttle.record_success(client)
            return True
        self.server.throttle.record_failure(client)
        time.sleep(0.2)
        self.close_connection = True
        # No WWW-Authenticate here: the UI shows its own login form instead of
        # a browser Basic-auth popup; API clients may still send Basic auth.
        self._json(401, {"error": "authentication required"})
        return False

    def _require_csrf(self) -> bool:
        if self.headers.get(CSRF_HEADER) == CSRF_VALUE:
            return True
        self.close_connection = True
        self._json(403, {"error": f"missing {CSRF_HEADER} header"})
        return False

    def _route(self, method: str) -> None:
        path = urlsplit(self.path).path

        # Static shell (login page + app bundle, no data) is public.
        if method == "GET" and path in self.server.static:
            body, content_type = self.server.static[path]
            self._send(200, body, content_type=content_type)
            return

        if method == "POST" and path == "/api/login":
            if not self._require_csrf():
                return
            self._handle_login()
            return
        if method == "POST" and path == "/api/logout":
            if not self._require_csrf():
                return
            self.server.sessions.revoke(self._session_token())
            self._send(
                204,
                extra_headers={
                    "Set-Cookie": f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
                },
            )
            return

        if not self._require_auth():
            return

        if method == "GET":
            if path == "/api/config":
                self._json(
                    200,
                    {
                        "lan_enabled": bool(self.server.config.lan_allowed_cidrs),
                        "lan_allowed_cidrs": list(self.server.config.lan_allowed_cidrs),
                        "public_host": self.server.config.public_host,
                    },
                )
                return
            if path == "/api/profiles":
                try:
                    profiles = self.server.manager.list_profiles()
                except DockerError as exc:
                    self.log_message("docker list failed: %s", exc.__class__.__name__)
                    self._json(502, {"error": "docker API failure"})
                    return
                self._json(200, profiles)
                return
            match = re.match(r"^/api/profiles/([0-9a-f]{16})/credentials$", path)
            if match:
                try:
                    creds = self.server.manager.get_credentials(match.group(1))
                except DockerError as exc:
                    self.log_message("docker inspect failed: %s", exc.__class__.__name__)
                    self._json(502, {"error": "docker API failure"})
                    return
                if not creds:
                    self._json(404, {"error": "profile not found"})
                    return
                self._json(200, creds)
                return
            match = re.match(r"^/api/profiles/([0-9a-f]{16})/ping$", path)
            if match:
                try:
                    result = self.server.manager.ping_profile(match.group(1))
                except DockerError as exc:
                    self.log_message("docker inspect failed: %s", exc.__class__.__name__)
                    self._json(502, {"error": "docker API failure"})
                    return
                if result is None:
                    self._json(404, {"error": "profile not found"})
                    return
                self._json(200, result)
                return
            self._json(404, {"error": "not found"})
            return

        if method == "POST":
            if path != "/api/profiles":
                self.close_connection = True
                self._json(404, {"error": "not found"})
                return
            if not self._require_csrf():
                return
            self._handle_create()
            return

        if method == "DELETE":
            match = re.match(r"^/api/profiles/([0-9a-f]{16})$", path)
            if not match:
                self._json(404, {"error": "not found"})
                return
            if not self._require_csrf():
                return
            try:
                deleted = self.server.manager.delete_profile(match.group(1))
            except DockerError as exc:
                self.log_message("docker delete failed: %s", exc.__class__.__name__)
                self._json(502, {"error": "docker API failure"})
                return
            if not deleted:
                self._json(404, {"error": "profile not found"})
                return
            self._send(204)
            return

        self._json(405, {"error": "method not allowed"})

    def _read_body(self, limit: int) -> bytes | None:
        content_length = self.headers.get("Content-Length")
        if content_length is None:
            self.close_connection = True
            self._json(411, {"error": "Content-Length required"})
            return None
        try:
            length = int(content_length)
        except ValueError:
            self.close_connection = True
            self._json(400, {"error": "invalid Content-Length"})
            return None
        if length < 0:
            self.close_connection = True
            self._json(400, {"error": "invalid Content-Length"})
            return None
        if length > limit:
            self.close_connection = True
            self._json(413, {"error": "request body too large"})
            return None
        body = b""
        while len(body) < length:
            chunk = self.rfile.read(length - len(body))
            if not chunk:
                break
            body += chunk
        if len(body) != length:
            self._json(400, {"error": "incomplete request body"})
            return None
        return body

    def _handle_login(self) -> None:
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "application/json":
            self.close_connection = True
            self._json(415, {"error": "expected application/json"})
            return
        body = self._read_body(MAX_JSON_BODY)
        if body is None:
            return
        try:
            data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._json(400, {"error": "invalid JSON"})
            return
        if not isinstance(data, dict):
            self._json(400, {"error": "invalid JSON"})
            return
        username = data.get("username")
        password = data.get("password")
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or len(username) > 128
            or len(password) > 512
        ):
            self._json(400, {"error": "invalid credentials payload"})
            return

        client = self._client_ip()
        retry_after = self.server.throttle.retry_after(client)
        if retry_after:
            self._json(
                429,
                {"error": "too many failed login attempts"},
                extra_headers={"Retry-After": str(retry_after)},
            )
            return
        if not self._credentials_ok(username, password):
            self.server.throttle.record_failure(client)
            time.sleep(0.2)
            self._json(401, {"error": "invalid credentials"})
            return
        self.server.throttle.record_success(client)
        token = self.server.sessions.create()
        cookie = (
            f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; "
            f"Max-Age={SESSION_TTL}"
        )
        self._json(200, {"ok": True}, extra_headers={"Set-Cookie": cookie})

    def _handle_create(self) -> None:
        body = self._read_body(MAX_BODY)
        if body is None:
            return

        try:
            file_bytes, filename, fields = parse_multipart(
                self.headers.get("Content-Type"), body
            )
            if len(file_bytes) > MAX_SIZE:
                raise BadRequest(f"file exceeds {MAX_SIZE} byte limit")
            lan = fields.get("lan", "").lower() in {"1", "true", "on", "yes"}
            created = self.server.manager.create_profile(
                file_bytes,
                filename,
                fields.get("name"),
                fields.get("username"),
                fields.get("password"),
                lan,
            )
        except (BadRequest, OvpnValidationError) as exc:
            self._json(400, {"error": str(exc)})
            return
        except NoPortAvailable:
            self._json(409, {"error": "no free proxy port in configured range"})
            return
        except DockerError as exc:
            self.log_message("docker create failed: %s", exc)
            self._json(502, {"error": "failed to start tunnel container"})
            return
        except Exception:
            traceback.print_exc(file=sys.stderr)
            self._json(500, {"error": "internal error"})
            return
        self._json(
            201,
            created,
            extra_headers={"Location": f"/api/profiles/{created['id']}"},
        )

    def do_GET(self) -> None:
        self._route("GET")

    def do_POST(self) -> None:
        self._route("POST")

    def do_DELETE(self) -> None:
        self._route("DELETE")

    def do_PUT(self) -> None:
        self._route("PUT")

    def do_PATCH(self) -> None:
        self._route("PATCH")

    def do_OPTIONS(self) -> None:
        self._json(405, {"error": "method not allowed"})


def main() -> int:
    try:
        cfg = load_config(dict(os.environ))
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    docker = DockerClient(cfg.docker_socket)
    try:
        docker.ping()
    except DockerError as exc:
        print(f"docker unavailable: {exc}", file=sys.stderr)
        return 2
    try:
        if not docker.image_exists(cfg.tunnel_image):
            print(
                f"tunnel image '{cfg.tunnel_image}' not found; build it first "
                "(docker compose build)",
                file=sys.stderr,
            )
            return 2
    except DockerError as exc:
        print(f"docker image check failed: {exc}", file=sys.stderr)
        return 2

    store = ProfileStore(cfg.data_dir, cfg.host_data_dir)
    try:
        store.ensure()
        manager = Manager(cfg, docker, store)
        removed = manager.reconcile()
        static = load_static()
        server = AppServer(manager, cfg, static)
    except (OSError, ConfigError, DockerError) as exc:
        print(f"startup failed: {exc}", file=sys.stderr)
        return 2

    if removed:
        print(f"removed {removed} orphan profile file(s)", file=sys.stderr)
    host, port = server.server_address[:2]
    print(f"ovpn-proxy-manager listening on http://{host}:{port}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
