"""Strict allowlist validation for untrusted .ovpn files.

The manager only accepts OpenVPN *client* profiles made of known, side-effect
free directives plus inline certificate blocks. Anything that could execute
code, read/write files, load plugins, or include another config is rejected.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

MAX_SIZE = 256 * 1024

# Inline data blocks accepted as-is (base64/PEM payload, never interpreted).
INLINE_BLOCKS = frozenset(
    {"ca", "cert", "key", "tls-auth", "tls-crypt", "extra-certs", "dh"}
)

# Directive -> validator for its arguments (a function taking the arg list).
# Every listed directive is safe on its own; arguments are validated below.

_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$")
_IPV6_RE = re.compile(r"^[0-9A-Fa-f:]{2,45}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_CIPHER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_CIPHERS_RE = re.compile(r"^:?[A-Za-z0-9-]{1,64}(?::[A-Za-z0-9-]{1,64})*$")
_PROTO_RE = re.compile(
    r"^(?:udp|tcp|tcp4|tcp6|udp4|udp6|tcp-client|tcp4-client|tcp6-client)$"
)
_TLS_NAME_RE = re.compile(r"^[A-Za-z0-9_.@*: -]{1,128}$")
_NAME_LINE_RE = re.compile(r"^([A-Za-z0-9-]+)$")


class OvpnValidationError(ValueError):
    """Raised when an uploaded profile violates the allowlist."""


@dataclass(frozen=True)
class OvpnProfile:
    auth_user_pass: bool
    remotes: tuple[str, ...]
    directives: tuple[str, ...]
    inline_blocks: frozenset[str]


def _no_args(args: list[str], line: int, name: str) -> None:
    if args:
        raise OvpnValidationError(f"line {line}: '{name}' takes no arguments")


def _one_token(args: list[str], line: int, name: str) -> str:
    if len(args) != 1 or not _TOKEN_RE.match(args[0]):
        raise OvpnValidationError(f"line {line}: invalid value for '{name}'")
    return args[0]


def _int_range(args: list[str], line: int, name: str, lo: int, hi: int) -> None:
    if len(args) != 1 or not args[0].isdigit():
        raise OvpnValidationError(f"line {line}: '{name}' requires an integer")
    value = int(args[0])
    if not lo <= value <= hi:
        raise OvpnValidationError(f"line {line}: '{name}' out of range")


def _validate_remote(args: list[str], line: int) -> None:
    if not 1 <= len(args) <= 3:
        raise OvpnValidationError(f"line {line}: invalid 'remote'")
    host = args[0]
    if not (_HOST_RE.match(host) or _IPV6_RE.match(host)):
        raise OvpnValidationError(f"line {line}: invalid remote host")
    if len(args) >= 2:
        if not args[1].isdigit() or not 1 <= int(args[1]) <= 65535:
            raise OvpnValidationError(f"line {line}: invalid remote port")
    if len(args) == 3 and not _PROTO_RE.match(args[2]):
        raise OvpnValidationError(f"line {line}: invalid remote protocol")


def _validate_auth(args: list[str], line: int) -> None:
    if len(args) != 1 or not _CIPHER_RE.match(args[0]):
        raise OvpnValidationError(f"line {line}: invalid 'auth'")


def _validate_cipher(args: list[str], line: int) -> None:
    if len(args) != 1 or not _CIPHER_RE.match(args[0]):
        raise OvpnValidationError(f"line {line}: invalid 'cipher'")


def _validate_data_ciphers(args: list[str], line: int) -> None:
    if len(args) != 1 or not _CIPHERS_RE.match(args[0]):
        raise OvpnValidationError(f"line {line}: invalid 'data-ciphers'")


def _validate_proto(args: list[str], line: int) -> None:
    if len(args) != 1 or not _PROTO_RE.match(args[0]):
        raise OvpnValidationError(f"line {line}: invalid 'proto'")


def _validate_dev(args: list[str], line: int) -> None:
    if len(args) != 1 or not re.match(r"^(?:tun|tap|utun)[A-Za-z0-9]*$", args[0]):
        raise OvpnValidationError(f"line {line}: invalid 'dev'")


def _validate_choice(choices: set[str]):
    def check(args: list[str], line: int, name: str) -> None:
        if len(args) != 1 or args[0].lower() not in choices:
            raise OvpnValidationError(f"line {line}: invalid '{name}'")

    return check


def _validate_verify_x509(args: list[str], line: int) -> None:
    if len(args) != 2 or not _TLS_NAME_RE.match(args[0]):
        raise OvpnValidationError(f"line {line}: invalid 'verify-x509-name'")
    if args[1] not in {"name", "name-prefix", "subject"}:
        raise OvpnValidationError(f"line {line}: invalid 'verify-x509-name' mode")


def _validate_resolv_retry(args: list[str], line: int) -> None:
    if len(args) != 1 or not (
        args[0] == "infinite" or (args[0].isdigit() and int(args[0]) <= 86400)
    ):
        raise OvpnValidationError(f"line {line}: invalid 'resolv-retry'")


def _validate_explicit_exit(args: list[str], line: int) -> None:
    if len(args) > 1 or (args and not (args[0].isdigit() and int(args[0]) <= 3600)):
        raise OvpnValidationError(f"line {line}: invalid 'explicit-exit-notify'")


def _validate_compress(args: list[str], line: int) -> None:
    if len(args) > 1 or (args and not _CIPHER_RE.match(args[0])):
        raise OvpnValidationError(f"line {line}: invalid 'compress'")


_NO_ARG = {
    "client",
    "nobind",
    "persist-key",
    "persist-tun",
    "tls-client",
    "pull",
    "auth-nocache",
    "remote-random",
}

_CHOICE = {
    "remote-cert-tls": {"server", "client"},
    "key-direction": {"0", "1", "bidirectional"},
    "topology": {"net30", "p2p", "subnet"},
    "allow-compression": {"yes", "no", "asym"},
}

_CUSTOM = {
    "remote": _validate_remote,
    "proto": _validate_proto,
    "dev": _validate_dev,
    "auth": _validate_auth,
    "cipher": _validate_cipher,
    "data-ciphers": _validate_data_ciphers,
    "verify-x509-name": _validate_verify_x509,
    "resolv-retry": _validate_resolv_retry,
    "explicit-exit-notify": _validate_explicit_exit,
    "compress": _validate_compress,
}

_INT_RANGES = {
    "verb": (0, 11),
    "mute": (0, 3600),
    "reneg-sec": (0, 604800),
    "tun-mtu": (576, 65535),
    "fragment": (32, 65535),
}


def validate_ovpn(data: bytes) -> OvpnProfile:
    """Validate raw .ovpn bytes; return metadata or raise OvpnValidationError."""
    if not data:
        raise OvpnValidationError("empty file")
    if len(data) > MAX_SIZE:
        raise OvpnValidationError(f"file exceeds {MAX_SIZE} byte limit")
    if b"\x00" in data:
        raise OvpnValidationError("file contains NUL bytes")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise OvpnValidationError("file is not valid UTF-8 text") from None

    directives: list[str] = []
    inline: set[str] = set()
    remotes: list[str] = []
    auth_user_pass = False

    block: str | None = None
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if block is not None:
            if line.lower() == f"</{block}>":
                block = None
            elif line.startswith("<"):
                raise OvpnValidationError(
                    f"line {lineno}: unexpected tag inside <{block}>"
                )
            continue

        if not line or line[0] in "#;":
            continue

        if line.startswith("<"):
            match = re.match(r"^<([A-Za-z0-9-]+)>$", line)
            if not match:
                raise OvpnValidationError(f"line {lineno}: unexpected tag")
            name = match.group(1).lower()
            if name not in INLINE_BLOCKS:
                raise OvpnValidationError(
                    f"line {lineno}: inline block <{name}> is not allowed"
                )
            block = name
            inline.add(name)
            continue

        try:
            parts = shlex.split(line, comments=False, posix=True)
        except ValueError:
            raise OvpnValidationError(f"line {lineno}: malformed quoting") from None
        if not parts:
            continue
        name = parts[0].lower()
        args = parts[1:]
        if not _NAME_LINE_RE.match(parts[0]):
            raise OvpnValidationError(f"line {lineno}: invalid directive")
        if name in ("script-security", "up", "down", "route-up", "route-pre-down",
                    "ipchange", "learn-address", "client-connect", "client-disconnect",
                    "auth-user-pass-verify", "plugin", "config", "chroot", "cd",
                    "setenv", "ignore", "ca", "cert", "key", "tls-auth", "tls-crypt",
                    "dh", "crl-verify", "secret", "askpass", "auth-user-pass-verify"):
            raise OvpnValidationError(
                f"line {lineno}: directive '{name}' is not allowed"
            )
        if name == "auth-user-pass":
            # v1: no file path arguments; credentials come from the manager.
            if args:
                raise OvpnValidationError(
                    f"line {lineno}: 'auth-user-pass' must not take a file path"
                )
            auth_user_pass = True
        elif name in _NO_ARG:
            _no_args(args, lineno, name)
        elif name in _CHOICE:
            _validate_choice(_CHOICE[name])(args, lineno, name)
        elif name in _CUSTOM:
            _CUSTOM[name](args, lineno)
            if name == "remote":
                remotes.append(args[0])
        elif name in _INT_RANGES:
            _int_range(args, lineno, name, *_INT_RANGES[name])
        else:
            raise OvpnValidationError(
                f"line {lineno}: directive '{name[:32]}' is not allowed"
            )
        directives.append(name)

    if block is not None:
        raise OvpnValidationError(f"unterminated inline block <{block}>")
    if not remotes:
        raise OvpnValidationError("profile has no 'remote' directive")

    return OvpnProfile(
        auth_user_pass=auth_user_pass,
        remotes=tuple(remotes),
        directives=tuple(directives),
        inline_blocks=frozenset(inline),
    )
