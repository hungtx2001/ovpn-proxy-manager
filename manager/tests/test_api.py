import base64
import contextlib
import http.client
import io
import json
import socket
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import (
    MAX_BODY,
    AppServer,
    BadRequest,
    Config,
    ConfigError,
    LoginThrottle,
    Manager,
    SessionStore,
    load_config,
    load_static,
)
from docker_api import DockerError
from store import ProfileStore

BASE_OVPN = b"""\
client
dev tun
proto udp
remote vpn.example.com 1194
nobind
persist-key
persist-tun
<ca>
-----BEGIN CERTIFICATE-----
MIIBexample
-----END CERTIFICATE-----
</ca>
"""

AUTH_OVPN = BASE_OVPN + b"auth-user-pass\n"

ADMIN = ("admin", "secret-password-123")


class FakeDocker:
    def __init__(self):
        self.containers = {}
        self.other_containers = []
        self.calls = []
        self.fail_create = False
        self.fail_start = False
        self.on_remove = None
        self._next = 0

    def list_containers(self, label=None):
        self.calls.append(("list", label))
        result = []
        for cid, container in self.containers.items():
            labels = container["Labels"]
            if label:
                key, value = label.split("=", 1)
                if labels.get(key) != value:
                    continue
            result.append(
                {
                    "Id": cid,
                    "Labels": dict(labels),
                    "State": container["State"],
                    "Ports": [
                        {
                            "PublicPort": container["port"],
                            "PrivatePort": 8888,
                            "Type": "tcp",
                        }
                    ],
                }
            )
        result.extend(self.other_containers)
        return result

    def create_container(self, name, spec):
        self.calls.append(("create", name, spec))
        if self.fail_create:
            raise DockerError("docker API POST failed: 500 boom", status=500)
        self._next += 1
        cid = f"cid{self._next}"
        port = int(
            spec["HostConfig"]["PortBindings"]["8888/tcp"][0]["HostPort"]
        )
        self.containers[cid] = {
            "Labels": dict(spec["Labels"]),
            "State": "created",
            "port": port,
            "spec": spec,
            "name": name,
        }
        return cid

    def start_container(self, cid):
        self.calls.append(("start", cid))
        if self.fail_start:
            raise DockerError("docker API POST failed: 500 nope", status=500)
        self.containers[cid]["State"] = "running"

    def remove_container(self, cid, force=True):
        self.calls.append(("remove", cid, force))
        if self.on_remove is not None:
            self.on_remove(cid)
        return self.containers.pop(cid, None) is not None


def multipart(fields, file_bytes=None, filename="test.ovpn", boundary="----testboundary"):
    chunks = []
    for key, value in fields.items():
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
        )
    if file_bytes is not None:
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
            f'filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()
            + file_bytes
            + b"\r\n"
        )
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


class ApiTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "profiles"
        self.store = ProfileStore(self.data_dir, self.data_dir)
        self.store.ensure()
        self.fake = FakeDocker()
        self.cfg = Config(
            admin_user=ADMIN[0],
            admin_password=ADMIN[1],
            manager_host="127.0.0.1",
            manager_port=0,
            data_dir=self.data_dir,
            host_data_dir=self.data_dir,
            port_min=38000,
            port_max=38099,
            tunnel_image="ovpn-proxy-manager-tunnel:local",
            docker_socket="/nonexistent",
            lan_allowed_cidrs=(),
        )
        self.manager = Manager(self.cfg, self.fake, self.store)
        self.server, self.port = self._serve(self.manager, self.cfg)

    def _serve(self, manager, cfg):
        server = AppServer(manager, cfg, load_static())
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(stop)
        return server, server.server_address[1]

    def http(self, method, path, body=None, headers=None, auth=True, port=None):
        hdrs = dict(headers or {})
        if auth:
            token = base64.b64encode(f"{ADMIN[0]}:{ADMIN[1]}".encode()).decode()
            hdrs["Authorization"] = f"Basic {token}"
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port if port is None else port, timeout=10
        )
        try:
            conn.request(method, path, body=body, headers=hdrs)
            response = conn.getresponse()
            data = response.read()
            return response.status, data, dict(response.getheaders())
        finally:
            conn.close()

    def create(
        self, ovpn=AUTH_OVPN, fields=None, filename="test.ovpn", lan=False, port=None
    ):
        form_fields = {}
        if ovpn is AUTH_OVPN or b"auth-user-pass" in ovpn:
            form_fields.update({"username": "vpnuser", "password": "vpn-secret-pw"})
        if fields:
            form_fields.update(fields)
        if lan:
            form_fields["lan"] = "1"
        body, content_type = multipart(form_fields, ovpn, filename)
        return self.http(
            "POST",
            "/api/profiles",
            body=body,
            headers={
                "Content-Type": content_type,
                "X-Requested-With": "ovpn-manager",
            },
            port=port,
        )

    def parse(self, data):
        return json.loads(data.decode("utf-8"))


class AuthAndRoutingTests(ApiTestCase):
    def test_requires_auth_for_api(self):
        status, _, headers = self.http("GET", "/api/profiles", auth=False)
        self.assertEqual(status, 401)
        # No native browser Basic-auth popup; the UI renders its own login form.
        self.assertNotIn("WWW-Authenticate", headers)

        token = base64.b64encode(b"admin:wrong-password").decode()
        status, _, _ = self.http(
            "GET", "/api/profiles", headers={"Authorization": f"Basic {token}"}, auth=False
        )
        self.assertEqual(status, 401)

    def test_basic_auth_still_accepted_for_api(self):
        status, data, _ = self.http("GET", "/api/profiles")
        self.assertEqual(status, 200)
        self.assertEqual(self.parse(data), [])

    def test_static_shell_is_public_with_security_headers(self):
        status, body, headers = self.http("GET", "/", auth=False)
        self.assertEqual(status, 200)
        self.assertIn(b"OVPN Proxy Manager", body)
        self.assertIn(b'id="login-form"', body)
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
        self.assertIn("object-src 'none'", headers.get("Content-Security-Policy", ""))
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertIn("camera=()", headers.get("Permissions-Policy", ""))
        status, body, headers = self.http("GET", "/app.js", auth=False)
        self.assertEqual(status, 200)
        self.assertIn(b"X-Requested-With", body)
        # Data endpoints stay protected.
        status, _, _ = self.http("GET", "/api/config", auth=False)
        self.assertEqual(status, 401)

    def test_csrf_header_required_for_mutations(self):
        body, content_type = multipart(
            {"username": "u", "password": "p"}, AUTH_OVPN
        )
        status, _, _ = self.http(
            "POST",
            "/api/profiles",
            body=body,
            headers={"Content-Type": content_type},
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.fake.calls, [])

    def test_unknown_route_404(self):
        status, _, _ = self.http("GET", "/nope")
        self.assertEqual(status, 404)


class CreateProfileTests(ApiTestCase):
    def test_create_loopback_profile(self):
        status, data, headers = self.create()
        self.assertEqual(status, 201, data)
        created = self.parse(data)
        profile_id = created["id"]
        self.assertRegex(profile_id, r"^[0-9a-f]{16}$")
        self.assertEqual(created["port"], 38000)
        self.assertEqual(created["name"], "test")
        self.assertEqual(created["status"], "running")
        self.assertFalse(created["lan"])
        self.assertTrue(created["proxy_username"])
        self.assertTrue(created["proxy_password"])
        self.assertEqual(headers.get("Location"), f"/api/profiles/{profile_id}")

        create_calls = [c for c in self.fake.calls if c[0] == "create"]
        self.assertEqual(len(create_calls), 1)
        _, name, spec = create_calls[0]
        self.assertEqual(name, f"ovpn-{profile_id}")
        self.assertEqual(spec["Image"], self.cfg.tunnel_image)

        host_config = spec["HostConfig"]
        binding = host_config["PortBindings"]["8888/tcp"][0]
        self.assertEqual(binding, {"HostIp": "127.0.0.1", "HostPort": "38000"})
        self.assertEqual(host_config["NetworkMode"], "bridge")
        self.assertEqual(host_config["CapDrop"], ["ALL"])
        self.assertEqual(host_config["CapAdd"], ["NET_ADMIN"])
        self.assertEqual(host_config["Devices"][0]["PathInContainer"], "/dev/net/tun")
        self.assertTrue(host_config["ReadonlyRootfs"])
        self.assertIn("no-new-privileges:true", host_config["SecurityOpt"])
        self.assertEqual(len(host_config["Mounts"]), 1)
        mount = host_config["Mounts"][0]
        self.assertEqual(mount["Type"], "bind")
        self.assertTrue(mount["ReadOnly"])
        self.assertEqual(mount["Target"], "/etc/openvpn/profile.ovpn")
        self.assertEqual(mount["Source"], str(self.data_dir / f"{profile_id}.ovpn"))
        self.assertEqual(mount["Source"], str(self.store.host_path(profile_id)))

        labels = spec["Labels"]
        self.assertEqual(labels["ovpn-manager"], "1")
        self.assertEqual(labels["ovpn-id"], profile_id)
        self.assertEqual(labels["ovpn-port"], "38000")
        self.assertEqual(labels["ovpn-lan"], "0")
        for forbidden in ("vpn-secret-pw", "proxy_password", created["proxy_password"]):
            self.assertNotIn(forbidden, json.dumps(labels))

        env = dict(item.split("=", 1) for item in spec["Env"])
        self.assertEqual(env["PROXY_USER"], created["proxy_username"])
        self.assertEqual(env["PROXY_PASS"], created["proxy_password"])
        self.assertEqual(env["VPN_USER"], "vpnuser")
        self.assertEqual(env["VPN_PASS"], "vpn-secret-pw")
        self.assertEqual(env["PROXY_PORT"], "8888")

        file_path = self.store.path(profile_id)
        self.assertEqual(file_path.read_bytes(), AUTH_OVPN)
        self.assertEqual(file_path.stat().st_mode & 0o777, 0o644)

        status, data, _ = self.http("GET", "/api/profiles")
        self.assertEqual(status, 200)
        profiles = self.parse(data)
        self.assertEqual(len(profiles), 1)
        self.assertEqual(profiles[0]["id"], profile_id)
        self.assertEqual(profiles[0]["port"], 38000)
        self.assertEqual(profiles[0]["status"], "running")
        self.assertEqual(profiles[0]["name"], "test")
        self.assertNotIn("proxy_password", json.dumps(profiles))
        self.assertNotIn(created["proxy_password"], data.decode())
        self.assertNotIn("vpn-secret-pw", data.decode())

    def test_display_name_sanitized(self):
        status, data, _ = self.create(
            ovpn=BASE_OVPN, fields={"name": "  My\nVPN\tProfile  "}
        )
        self.assertEqual(status, 201, data)
        self.assertEqual(self.parse(data)["name"], "My VPN Profile")

    def test_lan_exposes_on_all_interfaces_when_configured(self):
        cfg = replace(
            self.cfg, manager_port=0, lan_allowed_cidrs=("192.168.1.0/24",)
        )
        manager = Manager(cfg, self.fake, self.store)
        _, port = self._serve(manager, cfg)

        status, data, _ = self.http("GET", "/api/config", port=port)
        self.assertEqual(status, 200)
        self.assertEqual(
            self.parse(data),
            {"lan_enabled": True, "lan_allowed_cidrs": ["192.168.1.0/24"], "public_host": ""},
        )

        status, data, _ = self.create(lan=True, port=port)
        self.assertEqual(status, 201, data)
        created = self.parse(data)
        self.assertTrue(created["lan"])
        spec = [c for c in self.fake.calls if c[0] == "create"][0][2]
        binding = spec["HostConfig"]["PortBindings"]["8888/tcp"][0]
        self.assertEqual(binding["HostIp"], "0.0.0.0")
        self.assertEqual(spec["Labels"]["ovpn-lan"], "1")

    def test_lan_rejected_when_manager_not_configured(self):
        status, data, _ = self.http("GET", "/api/config")
        self.assertEqual(status, 200)
        self.assertEqual(
            self.parse(data),
            {"lan_enabled": False, "lan_allowed_cidrs": [], "public_host": ""},
        )
        status, data, _ = self.create(lan=True)
        self.assertEqual(status, 400)
        self.assertIn("LAN publishing disabled", self.parse(data)["error"])
        self.assertEqual(self.store.ids(), set())
        self.assertFalse([c for c in self.fake.calls if c[0] == "create"])

    def test_manager_rejects_lan_when_disabled(self):
        cfg = replace(self.cfg, lan_allowed_cidrs=())
        manager = Manager(cfg, self.fake, self.store)
        with self.assertRaises(BadRequest):
            manager.create_profile(
                BASE_OVPN, "x.ovpn", None, None, None, True
            )
        self.assertEqual(self.fake.calls, [])

    def test_ports_allocated_incrementally_and_stopped_containers_reserve(self):
        _, data1, _ = self.create()
        _, data2, _ = self.create()
        first = self.parse(data1)
        second = self.parse(data2)
        self.assertEqual((first["port"], second["port"]), (38000, 38001))

        for container in self.fake.containers.values():
            if container["Labels"]["ovpn-id"] == first["id"]:
                container["State"] = "exited"
        self.fake.other_containers.append(
            {
                "Id": "other",
                "Labels": {},
                "State": "running",
                "Ports": [{"PublicPort": 38002, "PrivatePort": 80, "Type": "tcp"}],
            }
        )
        _, data3, _ = self.create()
        self.assertEqual(self.parse(data3)["port"], 38003)

    def test_profile_without_auth_user_pass_ignores_credentials(self):
        status, data, _ = self.create(ovpn=BASE_OVPN, fields={"username": "u", "password": "p"})
        self.assertEqual(status, 201, data)
        spec = [c for c in self.fake.calls if c[0] == "create"][0][2]
        env = dict(item.split("=", 1) for item in spec["Env"])
        self.assertNotIn("VPN_USER", env)
        self.assertNotIn("VPN_PASS", env)

    def test_auth_user_pass_requires_credentials(self):
        body, content_type = multipart({}, AUTH_OVPN)
        status, data, _ = self.http(
            "POST",
            "/api/profiles",
            body=body,
            headers={
                "Content-Type": content_type,
                "X-Requested-With": "ovpn-manager",
            },
        )
        self.assertEqual(status, 400)
        self.assertIn("auth-user-pass", data.decode())
        self.assertEqual(self.store.ids(), set())
        self.assertFalse([c for c in self.fake.calls if c[0] == "create"])

    def test_rejects_invalid_ovpn(self):
        bad = b"client\nremote vpn.example.com\nscript-security 3\nup /bin/sh\n"
        status, data, _ = self.create(ovpn=bad)
        self.assertEqual(status, 400)
        self.assertIn("script-security", self.parse(data)["error"])
        self.assertEqual(self.store.ids(), set())
        self.assertFalse([c for c in self.fake.calls if c[0] == "create"])

    def test_rejects_non_ovpn_extension(self):
        status, data, _ = self.create(ovpn=BASE_OVPN, filename="config.txt")
        self.assertEqual(status, 400)
        self.assertIn(".ovpn", self.parse(data)["error"])

    def test_docker_failure_cleans_file_and_container(self):
        self.fake.fail_start = True
        status, data, _ = self.create()
        self.assertEqual(status, 502)
        self.assertEqual(self.store.ids(), set())
        self.assertEqual(self.fake.containers, {})
        remove_calls = [c for c in self.fake.calls if c[0] == "remove"]
        self.assertEqual(len(remove_calls), 1)

    def test_no_free_port_returns_409(self):
        self.fake.other_containers = [
            {"Id": f"x{port}", "Labels": {}, "State": "running",
             "Ports": [{"PublicPort": port, "PrivatePort": 80, "Type": "tcp"}]}
            for port in range(38000, 38100)
        ]
        status, data, _ = self.create()
        self.assertEqual(status, 409)
        self.assertEqual(self.store.ids(), set())

    def test_oversized_request_returns_413(self):
        token = base64.b64encode(f"{ADMIN[0]}:{ADMIN[1]}".encode()).decode()
        raw = (
            f"POST /api/profiles HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Authorization: Basic {token}\r\n"
            f"X-Requested-With: ovpn-manager\r\n"
            f"Content-Type: multipart/form-data; boundary=x\r\n"
            f"Content-Length: {MAX_BODY + 1}\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(raw)
            sock.settimeout(5)
            response = sock.recv(65536)
        self.assertIn(b"413", response.split(b"\r\n", 1)[0])

    def test_secrets_not_logged(self):
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            status, data, _ = self.create()
        self.assertEqual(status, 201, data)
        logs = captured.getvalue()
        self.assertNotIn("vpn-secret-pw", logs)
        self.assertNotIn(self.parse(data)["proxy_password"], logs)
        self.assertNotIn(ADMIN[1], logs)


class ConfigLoadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def env(self, **extra):
        env = {
            "ADMIN_PASSWORD": "longenough123",
            "DATA_DIR": str(Path(self.tmp.name) / "profiles"),
            "HOST_DATA_DIR": str(Path(self.tmp.name) / "profiles"),
        }
        env.update(extra)
        return env

    def test_lan_cidrs_parsed_and_normalized(self):
        cfg = load_config(
            self.env(LAN_ALLOWED_CIDRS="192.168.1.7/24, 10.0.0.0/8")
        )
        self.assertEqual(cfg.lan_allowed_cidrs, ("192.168.1.0/24", "10.0.0.0/8"))
        self.assertEqual(load_config(self.env()).lan_allowed_cidrs, ())

    def test_invalid_lan_cidr_rejected(self):
        for value in ("nope", "10.0.0.1/33", "2001:db8::/32"):
            with self.subTest(value=value):
                with self.assertRaises(ConfigError):
                    load_config(self.env(LAN_ALLOWED_CIDRS=value))

    def test_missing_or_short_admin_password_rejected(self):
        env = self.env()
        env.pop("ADMIN_PASSWORD")
        with self.assertRaises(ConfigError):
            load_config(env)
        with self.assertRaises(ConfigError):
            load_config(self.env(ADMIN_PASSWORD="short"))

    def test_host_data_dir_must_be_absolute_and_is_used_verbatim(self):
        profiles = str(Path(self.tmp.name) / "data" / "profiles")
        cfg = load_config(self.env(HOST_DATA_DIR=profiles))
        self.assertEqual(cfg.host_data_dir, Path(profiles))
        with self.assertRaises(ConfigError):
            load_config(self.env(HOST_DATA_DIR="relative/data/profiles"))


class DeleteProfileTests(ApiTestCase):
    def test_delete_removes_container_before_file(self):
        _, data, _ = self.create()
        profile_id = self.parse(data)["id"]
        file_path = self.store.path(profile_id)

        seen_file_at_remove = []

        def on_remove(cid):
            seen_file_at_remove.append(file_path.exists())

        self.fake.on_remove = on_remove
        status, _, _ = self.http(
            "DELETE",
            f"/api/profiles/{profile_id}",
            headers={"X-Requested-With": "ovpn-manager"},
        )
        self.assertEqual(status, 204)
        self.assertEqual(seen_file_at_remove, [True])
        self.assertFalse(file_path.exists())
        self.assertEqual(self.fake.containers, {})

        status, _, _ = self.http(
            "DELETE",
            f"/api/profiles/{profile_id}",
            headers={"X-Requested-With": "ovpn-manager"},
        )
        self.assertEqual(status, 404)

    def test_delete_requires_csrf_header(self):
        _, data, _ = self.create()
        profile_id = self.parse(data)["id"]
        status, _, _ = self.http("DELETE", f"/api/profiles/{profile_id}")
        self.assertEqual(status, 403)
        self.assertTrue(self.store.exists(profile_id))

    def test_delete_orphan_file_succeeds(self):
        orphan = "abcdef0123456789"
        self.store.write(orphan, b"client\n")
        status, _, _ = self.http(
            "DELETE",
            f"/api/profiles/{orphan}",
            headers={"X-Requested-With": "ovpn-manager"},
        )
        self.assertEqual(status, 204)
        self.assertFalse(self.store.exists(orphan))

    def test_delete_bad_id_404(self):
        status, _, _ = self.http(
            "DELETE",
            "/api/profiles/../../etc/passwd",
            headers={"X-Requested-With": "ovpn-manager"},
        )
        self.assertEqual(status, 404)


class LoginSessionTests(ApiTestCase):
    def login(self, username="admin", password=ADMIN[1], headers=None, body=None):
        payload = json.dumps({"username": username, "password": password}).encode()
        hdrs = {
            "Content-Type": "application/json",
            "X-Requested-With": "ovpn-manager",
        }
        if headers:
            hdrs.update(headers)
        return self.http(
            "POST",
            "/api/login",
            body=payload if body is None else body,
            headers=hdrs,
            auth=False,
        )

    def extract_cookie(self, headers):
        set_cookie = headers.get("Set-Cookie", "")
        self.assertIn("ovpn_session=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Strict", set_cookie)
        return set_cookie.split(";", 1)[0]

    def test_login_sets_cookie_and_grants_api_access(self):
        status, data, headers = self.login()
        self.assertEqual(status, 200, data)
        cookie = self.extract_cookie(headers)

        status, data, _ = self.http(
            "GET", "/api/profiles", headers={"Cookie": cookie}, auth=False
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.parse(data), [])

        # Mutations with session cookie still require the CSRF header.
        status, _, _ = self.http(
            "DELETE",
            "/api/profiles/0123456789abcdef",
            headers={"Cookie": cookie},
            auth=False,
        )
        self.assertEqual(status, 403)

        status, _, headers = self.http(
            "POST",
            "/api/logout",
            headers={"Cookie": cookie, "X-Requested-With": "ovpn-manager"},
            auth=False,
        )
        self.assertEqual(status, 204)
        self.assertIn("Max-Age=0", headers.get("Set-Cookie", ""))
        status, _, _ = self.http(
            "GET", "/api/profiles", headers={"Cookie": cookie}, auth=False
        )
        self.assertEqual(status, 401)

    def test_login_requires_csrf_header(self):
        status, _, _ = self.http(
            "POST",
            "/api/login",
            body=json.dumps({"username": "admin", "password": ADMIN[1]}).encode(),
            headers={"Content-Type": "application/json"},
            auth=False,
        )
        self.assertEqual(status, 403)

    def test_login_rejects_bad_credentials_and_media_type(self):
        status, _, _ = self.login(password="wrong-password")
        self.assertEqual(status, 401)
        status, _, _ = self.login(body=b"not json")
        self.assertEqual(status, 400)
        status, _, _ = self.http(
            "POST",
            "/api/login",
            body=b"{}",
            headers={
                "Content-Type": "text/plain",
                "X-Requested-With": "ovpn-manager",
            },
            auth=False,
        )
        self.assertEqual(status, 415)

    def test_login_throttled_after_failures(self):
        for _ in range(5):
            status, _, _ = self.login(password="wrong-password")
            self.assertEqual(status, 401)
        status, data, headers = self.login()
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)

    def test_login_rejects_oversized_body(self):
        status, _, _ = self.login(body=b"x" * 9000)
        self.assertEqual(status, 413)

    def test_session_cookie_tampering_rejected(self):
        status, _, _ = self.http(
            "GET", "/api/profiles", headers={"Cookie": "ovpn_session=forged"}, auth=False
        )
        self.assertEqual(status, 401)

    def basic_attempt(self, password):
        token = base64.b64encode(f"admin:{password}".encode()).decode()
        return self.http(
            "GET",
            "/api/profiles",
            headers={"Authorization": f"Basic {token}"},
            auth=False,
        )

    def test_basic_failures_share_lockout_with_login(self):
        for _ in range(5):
            status, _, _ = self.basic_attempt("wrong-password")
            self.assertEqual(status, 401)
        # Correct Basic auth is now locked too.
        status, _, headers = self.basic_attempt(ADMIN[1])
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)
        # Login uses the same counter for this client.
        status, _, _ = self.login()
        self.assertEqual(status, 429)

    def test_login_failures_lock_basic_auth(self):
        for _ in range(5):
            status, _, _ = self.login(password="wrong-password")
            self.assertEqual(status, 401)
        status, _, _ = self.basic_attempt(ADMIN[1])
        self.assertEqual(status, 429)

    def test_missing_credentials_do_not_count_toward_lockout(self):
        for _ in range(10):
            status, _, _ = self.http("GET", "/api/profiles", auth=False)
            self.assertEqual(status, 401)
        # Credentials still work; requests without credentials were not counted.
        status, _, _ = self.login()
        self.assertEqual(status, 200)


class SessionStoreTests(unittest.TestCase):
    def test_create_validate_revoke(self):
        store = SessionStore(ttl=60, max_sessions=2)
        first = store.create()
        second = store.create()
        self.assertTrue(store.validate(first))
        third = store.create()  # evicts least-recently-expiring (second)
        self.assertTrue(store.validate(first))
        self.assertTrue(store.validate(third))
        self.assertFalse(store.validate(second))
        store.revoke(first)
        self.assertFalse(store.validate(first))

    def test_expired_session_rejected(self):
        store = SessionStore(ttl=-1)
        token = store.create()
        self.assertFalse(store.validate(token))

    def test_throttle_lockout_and_reset(self):
        throttle = LoginThrottle(max_failures=2, window=60, lockout=30)
        self.assertEqual(throttle.retry_after("ip"), 0)
        throttle.record_failure("ip")
        self.assertEqual(throttle.retry_after("ip"), 0)
        throttle.record_failure("ip")
        self.assertGreater(throttle.retry_after("ip"), 0)
        throttle.record_success("ip")
        self.assertEqual(throttle.retry_after("ip"), 0)


class ReconcileTests(ApiTestCase):
    def test_reconcile_removes_only_orphan_files(self):
        _, data, _ = self.create()
        profile_id = self.parse(data)["id"]
        orphan = "aaaaaaaaaaaaaaaa"
        self.store.write(orphan, b"client\n")
        removed = self.manager.reconcile()
        self.assertEqual(removed, 1)
        self.assertTrue(self.store.exists(profile_id))
        self.assertFalse(self.store.exists(orphan))


if __name__ == "__main__":
    unittest.main()
