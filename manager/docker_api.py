"""Minimal Docker Engine API client over the Unix socket (stdlib only)."""

from __future__ import annotations

import http.client
import json
import socket
from urllib.parse import quote, urlencode


class DockerError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class DockerClient:
    def __init__(self, socket_path: str = "/var/run/docker.sock", timeout: float = 30.0):
        self.socket_path = socket_path
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        params: dict | None = None,
        ok_statuses: tuple[int, ...] = (200,),
    ) -> tuple[int, bytes]:
        if params:
            path = f"{path}?{urlencode(params)}"
        payload = None
        headers = {"Host": "docker"}
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn = _UnixConnection(self.socket_path, self.timeout)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
        except (OSError, http.client.HTTPException) as exc:
            raise DockerError(f"docker socket error: {exc.__class__.__name__}") from None
        finally:
            conn.close()
        if status not in ok_statuses:
            detail = ""
            try:
                parsed = json.loads(data.decode("utf-8", "replace"))
                if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
                    detail = parsed["message"][:300]
            except ValueError:
                pass
            raise DockerError(
                f"docker API {method} {path.split('?')[0]} failed: {status}"
                + (f" {detail}" if detail else ""),
                status=status,
            )
        return status, data

    def ping(self) -> None:
        self._request("GET", "/_ping")

    def image_exists(self, image: str) -> bool:
        try:
            self._request("GET", f"/images/{quote(image, safe='/:')}/json")
            return True
        except DockerError as exc:
            if exc.status == 404:
                return False
            raise

    def list_containers(self, label: str | None = None) -> list[dict]:
        params: dict[str, str] = {"all": "1"}
        if label:
            params["filters"] = json.dumps({"label": [label]})
        _, data = self._request("GET", "/containers/json", params=params)
        try:
            containers = json.loads(data.decode("utf-8"))
        except ValueError:
            raise DockerError("invalid JSON from docker API") from None
        if not isinstance(containers, list):
            raise DockerError("unexpected response from docker API")
        return containers

    def create_container(self, name: str, spec: dict) -> str:
        _, data = self._request(
            "POST",
            "/containers/create",
            body=spec,
            params={"name": name},
            ok_statuses=(201,),
        )
        try:
            container_id = json.loads(data.decode("utf-8"))["Id"]
        except (ValueError, KeyError, TypeError):
            raise DockerError("unexpected create response from docker API") from None
        if not isinstance(container_id, str) or not container_id:
            raise DockerError("unexpected create response from docker API")
        return container_id

    def start_container(self, container_id: str) -> None:
        self._request(
            "POST",
            f"/containers/{quote(container_id, safe='')}/start",
            ok_statuses=(204, 304),
        )

    def remove_container(self, container_id: str, force: bool = True) -> bool:
        """Remove container; return False if it was already gone."""
        try:
            self._request(
                "DELETE",
                f"/containers/{quote(container_id, safe='')}",
                params={"force": "1" if force else "0", "v": "1"},
                ok_statuses=(204,),
            )
            return True
        except DockerError as exc:
            if exc.status == 404:
                return False
            raise

    def inspect_container(self, container_id: str) -> dict | None:
        try:
            _, data = self._request(
                "GET",
                f"/containers/{quote(container_id, safe='')}/json",
                ok_statuses=(200,),
            )
            parsed = json.loads(data.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except DockerError as exc:
            if exc.status == 404:
                return None
            raise
