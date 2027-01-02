# Design

## Goal

A web UI where an admin imports and deletes `.ovpn` files. Every imported file
runs as its own tunnel and exposes one proxy port that other machines can use,
so all traffic through that port leaves from one exit IP.

## Components

- **Manager** (one small Python service, stdlib HTTP server or minimal
  framework): serves the UI and JSON API, talks to the Docker API over the
  socket, owns `data/profiles/`.
- **Tunnel container** per profile: OpenVPN client + gost proxy (HTTP and
  SOCKS5 on the same single port) with egress forced through `tun0`. Same
  image as `hesam-init/docker-ovpn-socks` in spirit; no separate proxy
  container.
- **Docker labels** carry profile id, port, and creation time; the manager
  reconstructs state from labels + files on startup.

## API

| Method | Path | Effect |
|---|---|---|
| `GET` | `/` | UI (upload form + profile table + delete buttons) |
| `GET` | `/api/profiles` | list `{id, name, port, status}` |
| `POST` | `/api/profiles` | multipart `.ovpn`; validate, allocate port, start container |
| `DELETE` | `/api/profiles/{id}` | stop + remove container, delete file, release port |

Port allocation: first free port in `[PORT_MIN, PORT_MAX]` (default
`38000..38099`), skipping any port published by an existing container.

## Import validation

1. Size cap (e.g. 256 KiB), UTF-8 text only.
2. Parse directives line by line (handling inline `<ca>`, `<key>`, `<cert>`,
   `<tls-auth>` blocks as opaque data).
3. Allowlist: `client`, `dev`, `proto`, `remote`, `resolv-retry`, `nobind`,
   `persist-key`, `persist-tun`, `remote-cert-tls`, `auth`, `cipher`,
   `data-ciphers`, `auth-user-pass`, `verb`, `mute`, `reneg-sec`,
   `tun-mtu`, `fragment`, `key-direction`, `tls-client`, `verify-x509-name`,
   `topology`, `pull`, `explicit-exit-notify`, `compress`, `allow-compression`,
   plus the inline certificate blocks.
4. Reject any `script-security`, `up`, `down`, `route-up`, `route-pre-down`,
   `ipchange`, `learn-address`, `client-connect`, `client-disconnect`,
   `auth-user-pass-verify`, `plugin`, `config`, `chroot`, `cd`, `setenv`,
   `ignore` and unknown directives. Any path argument must stay inside the
   profile's own mount and is not allowed at all in v1.
5. Reject embedded `remote` targets outside the expected VPN provider set?
   Not in v1; user is admin and chooses provider.

## Credentials

If the `.ovpn` needs `auth-user-pass`, the UI accepts username/password and
passes them as container env vars; they are stored only in the container
config, never in git or logs. Password is not echoed back by the API.

## Isolation

- Each container is created from a fixed image with a fixed entrypoint; the
  `.ovpn` file is mounted read-only at one path.
- Containers run without host networking and with only `CAP_NET_ADMIN` plus
  `/dev/net/tun`.
- Egress firewall inside each container blocks traffic outside `tun0`
  (kill-switch); no proxy listener starts before the tunnel is up.
- Proxy requires authentication; ports published on `0.0.0.0:<port>` only when
  the admin explicitly enables LAN access for that profile (default loopback).
- Host firewall: a `DOCKER-USER` rule restricts published proxy ports to the
  admin-configured source CIDRs, independent of UFW.

## Delete semantics

Delete removes the container first (so the proxy dies before the config file
disappears), then deletes the file, then frees the port from the allocation
state. Idempotent: deleting a missing profile returns 404 or success without
touching other containers.

## Non-goals (v1)

- No multi-user accounts, no RBAC.
- No automatic failover to another profile.
- No WireGuard import (OpenVPN only).
- No per-profile bandwidth accounting.
