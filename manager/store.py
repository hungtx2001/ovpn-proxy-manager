"""Profile file storage and proxy port allocation."""

from __future__ import annotations

import os
import re
import secrets
from pathlib import Path

ID_RE = re.compile(r"^[0-9a-f]{16}$")
FILE_RE = re.compile(r"^([0-9a-f]{16})\.ovpn$")


class NoPortAvailable(RuntimeError):
    pass


def new_profile_id() -> str:
    return secrets.token_hex(8)


def allocate_port(used: set[int], port_min: int, port_max: int) -> int:
    for port in range(port_min, port_max + 1):
        if port not in used:
            return port
    raise NoPortAvailable("no free proxy port in configured range")


class ProfileStore:
    """Owns data/profiles. Files are named by server-generated ids only."""

    def __init__(self, data_dir: Path, host_data_dir: Path):
        self.data_dir = Path(data_dir)
        self.host_data_dir = Path(host_data_dir)

    def ensure(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.data_dir, 0o700)

    def path(self, profile_id: str) -> Path:
        if not ID_RE.match(profile_id):
            raise ValueError("invalid profile id")
        return self.data_dir / f"{profile_id}.ovpn"

    def host_path(self, profile_id: str) -> Path:
        if not ID_RE.match(profile_id):
            raise ValueError("invalid profile id")
        return self.host_data_dir / f"{profile_id}.ovpn"

    def exists(self, profile_id: str) -> bool:
        return self.path(profile_id).is_file()

    def write(self, profile_id: str, data: bytes) -> None:
        target = self.path(profile_id)
        tmp = self.data_dir / f".{profile_id}.tmp"
        # 0644 (data dir stays 0700): the tunnel container runs with CAP_DROP=ALL
        # (no CAP_DAC_OVERRIDE) and mounts only this file read-only, so it must
        # be readable by uid 0 even when the manager runs as a normal user.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.fchmod(fd, 0o644)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        except BaseException:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            raise

    def delete(self, profile_id: str) -> bool:
        try:
            self.path(profile_id).unlink()
            return True
        except FileNotFoundError:
            return False

    def ids(self) -> set[str]:
        if not self.data_dir.is_dir():
            return set()
        out: set[str] = set()
        for entry in self.data_dir.iterdir():
            match = FILE_RE.match(entry.name)
            if match and entry.is_file():
                out.add(match.group(1))
        return out
