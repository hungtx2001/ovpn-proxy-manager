# ovpn-proxy-manager

Self-hosted manager for OpenVPN client profiles. Each imported `.ovpn` file
becomes one isolated tunnel container exposing exactly one proxy port (HTTP and
SOCKS5 with proxy auth) whose connections egress through that container's
`tun0`, with a kill-switch. Import/delete profiles and copy ready-to-use
`http://` / `socks5://` proxy URLs from a clean web UI.

## Screenshots

### Dashboard
![OVPN Proxy Manager Dashboard](docs/screenshots/dashboard.png)

### Sign in
![OVPN Proxy Manager Sign In](docs/screenshots/login.png)

## Core idea

- Upload `.ovpn` -> manager validates it, allocates the next free port, writes
  the file under a generated id, starts one container (OpenVPN client + gost
  proxy bound to `tun0`), and exposes authenticated HTTP + SOCKS5 proxy access.
- One-click **HTTP** and **SOCKS5** copy buttons on every active tunnel row
  (uses `PUBLIC_HOST` from `.env` when configured).
- Live **Latency** check (auto-polled every 30s and clickable on demand) that
  measures real round-trip latency through each tunnel and shows country code /
  exit IP on hover.
- Delete profile -> container removed first, then file deleted, port released.
- State is derived from files in `data/profiles/` plus Docker container labels
  (`ovpn-manager=1`); no database.
- One file = one tunnel = one exit IP = one port.

## Security model (non-negotiable)

- `.ovpn` files are executable OpenVPN config: they can request
  `script-security`, `up`/`down` scripts, nested `config` files. Treat every
  uploaded file as untrusted input.
- Only an admin may import/delete. Dashboard is bound to loopback by default
  (`127.0.0.1`) and never exposed publicly; remote access via SSH tunnel.
- Validate directives against an explicit allowlist before use; reject
  `script-security`, `up`, `down`, `route-up`, `ipchange`, `plugin`, nested
  `config`, path arguments, and any unknown directive or inline block.
- Store files under a server-generated ID; mount exactly that one file
  read-only into its container. Never mount the profiles directory writable or
  a shared mount.
- The manager holds the Docker socket; running it is root-equivalent. It must
  never be reachable from the network without authentication.
- Proxy ports exposed to other machines require proxy auth (user/password) and
  a host firewall rule in Docker's `DOCKER-USER` chain, because Docker
  publishes bypass UFW.
- Kill-switch in each tunnel container: egress is dropped except loopback, the
  VPN remote endpoint(s), bootstrap DNS, and `tun+`. The proxy only starts
  after `tun0` is up, and stops if the tunnel drops.

## Layout

```
manager/        web UI + JSON API + Docker orchestration (Python stdlib only)
tunnel/         tunnel container image (OpenVPN + gost, kill-switch entrypoint)
scripts/        host firewall helper for DOCKER-USER
docs/           design and threat notes
data/profiles/  uploaded .ovpn files (gitignored)
```

## Run with Docker Compose

```sh
cp .env.example .env
# edit .env: set ADMIN_PASSWORD and HOST_DATA_DIR to the absolute host path
# of ./data/profiles (NOT ./data; the manager writes <id>.ovpn there)
docker compose --profile build-only build   # builds manager + tunnel image
docker compose up -d                        # starts manager only
```

`HOST_DATA_DIR` must point at the `profiles` subdirectory that corresponds to
`DATA_DIR=/data/profiles` inside the container: the manager writes
`<id>.ovpn` directly into that directory and asks Docker to bind-mount
`<HOST_DATA_DIR>/<id>.ovpn`. Pointing it at `.../data` makes Docker mount a
non-existent host path.

The manager runs with host networking and listens on `127.0.0.1:18080`
(override `MANAGER_PORT` in `.env`). `MANAGER_HOST` defaults to `127.0.0.1`; set it to `0.0.0.0` only if you intentionally expose the dashboard and have opened the port in the host firewall. Reach it from your workstation through an SSH tunnel:

```sh
ssh -L 18080:127.0.0.1:18080 user@server
# then open http://127.0.0.1:18080/ and sign in with ADMIN_USER/ADMIN_PASSWORD
```

### Dashboard security

- Listener defaults to loopback (`127.0.0.1`); set `MANAGER_HOST=0.0.0.0` to
  expose it directly. There is no TLS in the manager: prefer SSH port
  forwarding, or put it behind your own TLS reverse proxy when exposed
  publicly.
- Sign in via the login form: `POST /api/login` sets an opaque session cookie
  (`HttpOnly; SameSite=Strict`, 8 h idle expiry; sessions live in memory, so a
  manager restart logs you out). Logout revokes the session server-side and
  clears the cookie. `Secure` is omitted because loopback HTTP is the intended
  transport; terminate TLS in front if you expose it otherwise.
- API clients may still send HTTP Basic auth on any `/api/*` request. The
  server does not send `WWW-Authenticate`, so browsers show the login form
  instead of a native password popup.
- Failed authentication is delayed and rate-limited per client across both
  authentication paths (login form and Basic auth share one counter: 5
  failures in 5 min trigger a 60 s lockout, `429` + `Retry-After`). Requests
  without credentials get `401` and are not counted. Credential comparison uses
  constant-time digests and never logs usernames/passwords.
- CSRF: all `POST`/`DELETE` requests (including login/logout) require
  `X-Requested-With: ovpn-manager`; no CORS headers are sent, so cross-origin
  pages cannot send it or read responses.
- Security headers on every response: strict CSP (`default-src 'self'`,
  `object-src 'none'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`. Only static UI
  assets are served without authentication; all data endpoints require auth.

Compose mounts `/var/run/docker.sock` into the manager; that is required for
it to create tunnel containers and is root-equivalent on the host.

### LAN access and host firewall

By default a proxy port is published only on `127.0.0.1` (reachable through an
SSH tunnel or from the server itself), and LAN publishing is disabled in the
manager. To enable LAN publishing, both steps are required:

1. Install the `DOCKER-USER` rule on the host, allowing only your source CIDRs:

   ```sh
   sudo ./scripts/firewall.sh apply 192.168.1.0/24 203.0.113.10
   sudo ./scripts/firewall.sh show
   sudo ./scripts/firewall.sh clear
   ```

2. Set the same CIDRs in `.env` (comma-separated, IPv4 only) and restart the
   manager: `LAN_ALLOWED_CIDRS=192.168.1.0/24,203.0.113.10`.

Until `LAN_ALLOWED_CIDRS` is set, the LAN checkbox is disabled and the API
rejects `lan=1`. With it set, checking "Expose proxy on all interfaces (LAN)"
publishes the proxy on `0.0.0.0:<port>`; the manager UI shows the configured
CIDRs as a reminder. Proxy credentials are still required regardless.

Docker-published ports bypass UFW, and in `DOCKER-USER`/`FORWARD` packets have
already been DNAT'd: the destination port is the container port (`8888`), not
the published host port. The script therefore matches TCP `--dport 8888` plus
conntrack original destination port `PORT_MIN:PORT_MAX` (default
`38000:38099`) and drops `NEW` connections from sources outside the allowed
CIDRs. This scopes the rule to tunnel containers and leaves unrelated
published services (for example host port `11001` -> container port `1081`)
untouched.

### Proxy usage

After import the UI shows the proxy username/password once. Save them; the
proxy password is stored only in the container's environment and is never
returned by list endpoints. It cannot be recovered later — delete and
re-import to rotate credentials.

```sh
curl -x http://USER:PASS@HOST:38000 https://ifconfig.me
curl --socks5-hostname USER:PASS@HOST:38000 https://ifconfig.me
```

Both HTTP and SOCKS5 work on the same port (gost `auto` handler, auth
required). Losing the tunnel blocks egress; the proxy container restarts via
`unless-stopped`.

## Local development (without Compose)

Requires Python 3.11+, Docker daemon reachable, and host `/dev/net/tun`.

```sh
docker build -t ovpn-proxy-manager-tunnel:local ./tunnel
ADMIN_PASSWORD='a-long-password' TUNNEL_IMAGE=ovpn-proxy-manager-tunnel:local \
  python3 manager/app.py
```

When run directly on the host, `HOST_DATA_DIR` defaults to `DATA_DIR`
(`./data/profiles`), so no extra path mapping is needed. For remote Docker or
a manager container, set `HOST_DATA_DIR` to the absolute host path that
corresponds to `DATA_DIR` — i.e. the directory that directly contains
`<id>.ovpn`. In Compose that is `<repo>/data/profiles`, not `<repo>/data`.

## API

Static UI assets (`/`, `/app.js`, `/app.css`) are public. All `/api/*` routes
require authentication: either the session cookie from `POST /api/login` or
HTTP Basic auth (`ADMIN_USER`/`ADMIN_PASSWORD`). Mutating requests (`POST`,
`DELETE`, including login/logout) also require `X-Requested-With:
ovpn-manager` (CSRF protection; no CORS headers are sent).

| Method | Path | Effect |
|---|---|---|
| `GET` | `/` | UI (login form, upload form, profile table, delete) |
| `POST` | `/api/login` | JSON `{username, password}` -> sets `ovpn_session` cookie |
| `POST` | `/api/logout` | revoke session, clear cookie |
| `GET` | `/api/config` | `{lan_enabled, lan_allowed_cidrs}` for the UI |
| `GET` | `/api/profiles` | list `{id, name, port, status, lan, created}` |
| `POST` | `/api/profiles` | multipart fields `file` (`.ovpn`), optional `name`, `username`, `password` (required if profile has `auth-user-pass`), `lan=1` (only when `LAN_ALLOWED_CIDRS` is configured); returns profile plus one-time `proxy_username`/`proxy_password` |
| `DELETE` | `/api/profiles/{id}` | stop + remove container, delete file, release port; `404` if absent |

Port allocation: first free port in `[PORT_MIN, PORT_MAX]`, skipping any port
published by an existing container and any port reserved by a manager
container label (including stopped ones).

Upload limits: 256 KiB file cap, UTF-8 text only, strict directive allowlist
(`manager/ovpn.py`). Inline blocks accepted: `ca`, `cert`, `key`, `tls-auth`,
`tls-crypt`, `extra-certs`, `dh`. Inline certs/keys must be embedded; file-path
arguments are rejected.

## Tunnel container details

- Fixed image entrypoint; the single profile file is bind-mounted read-only at
  `/etc/openvpn/profile.ovpn`.
- Runs with `CAP_DROP=ALL`, only `CAP_NET_ADMIN` added, `/dev/net/tun` device,
  read-only rootfs, tmpfs `/run` and `/tmp`, `no-new-privileges`, bridge
  network only (no host networking, no Docker socket).
- Host path for the read-only profile mount is
  `HOST_DATA_DIR/<id>.ovpn`; in Compose `HOST_DATA_DIR` must be the absolute
  host path of `./data/profiles`.
- OpenVPN is started with `--script-security 0 --redirect-gateway def1`;
  VPN credentials (when needed) are written to tmpfs mode 600 and never passed
  on the command line or logged.
- Kill-switch allows only loopback, traffic to the profile's resolved `remote`
  endpoints, DNS to the container's configured resolver, and egress on `tun+`.
  Bootstrap DNS stays allowed so OpenVPN can reconnect; proxy target traffic
  must use `tun0` (all other egress is dropped, including IPv6 when present).
- Proxy port inside the container is `8888/tcp`; host port comes from the
  allocation. Proxy credentials are generated per profile.

## Tests

Manager unit tests use the stdlib only (no Docker daemon needed):

```sh
cd manager && python3 -m unittest discover -s tests -v
sh -n tunnel/entrypoint.sh tunnel/killswitch.sh scripts/firewall.sh
```

## Non-goals (v1)

- No multi-user accounts, no RBAC (single admin account; sessions are in-memory
  and there is no persistent login audit log).
- No automatic failover to another profile.
- No WireGuard import (OpenVPN only).
- No per-profile bandwidth accounting.
- No credential rotation in place (delete + re-import).
- No per-profile external-file `.ovpn` parts (certs/keys must be inline).
