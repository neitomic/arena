# HTTP & Vsock API Reference

## Transport & Authentication

`arenad` speaks HTTP/1.1 (`Connection: close`) over:
- **Unix domain socket** (`paths.api_sock`, default `/run/arena/api.sock`) — authenticated via `SO_PEERCRED` (`root` or `auth.allowed_gids`).
- **TCP + mTLS** (`tcp.listen`) — authenticated via client certificate signed by `tls.client_ca`.

Request limits:
- Max line length: `8 KiB`, max headers: `64`.
- Max request body: `64 MiB` (`MAX_CHUNK`).
- `Transfer-Encoding` on requests is rejected; conflicting or non-numeric `Content-Length` returns `400`.

## HTTP Endpoints

### `POST /v1/sandboxes` — Create Sandbox

Request JSON (specify either `template` or `image`, not both):

```json
{
  "template": "base",
  "template_version": "1.1.0",
  "name": "dev",
  "ttl_s": 1800,
  "persists": [
    { "name": "work", "guest_path": "/work" }
  ]
}
```

Or boot from a published project image:

```json
{
  "image": "myapp:feature-auth",
  "name": "auth-test",
  "ttl_s": 600
}
```

Response (`201 Created`):

```json
{
  "sandbox_id": "sb-01M86YJS8CZQKGB5DBWKRJYXP3",
  "template": "base",
  "template_version": "1.1.0",
  "mem_mib": 4096,
  "vcpu": 2,
  "restore_ms": 412,
  "ready_ms": 412,
  "expires_at": "2026-11-24T15:00:00Z",
  "name": "dev",
  "persists": [{ "name": "work", "guest_path": "/work" }]
}
```

Notes:
- Restored snapshots keep their template's `mem_mib` and `vcpu`; passing different values returns `400 machine_config_mismatch`.
- `ttl_s` defaults to `limits.default_ttl_s` (1800s) and must be `1..=limits.max_ttl_s` (uncapped when `limits.max_ttl_s = 0`). Passing `ttl_s: 0` disables expiry and returns `"expires_at": "never"`, provided `limits.allow_no_ttl = true` on the host.
- `name` and each `persists[].name` must match `1..=64` of `[A-Za-z0-9_.-]`, start with an ASCII alphanumeric, and not start with `sb-`.
- Each persistent volume can be attached to at most one live sandbox at a time.

---

### `GET /v1/sandboxes` — List Running Sandboxes

Response (`200 OK`): JSON array of `Meta` objects for all sandboxes in `Running` state.

---

### `GET /v1/templates` — List Published Templates

Response (`200 OK`): JSON array of template `Manifest` objects (`name`, `version`, `vcpu`, `mem_mib`, `volume_slots`, `volume_bytes`, `built_at`, etc.).

---

### `GET /v1/images` — List Published Project Images

Response (`200 OK`): JSON array of `ImageManifest` objects (`name`, `tag`, `parent`, `built_at`, etc.).

---

### `GET /v1/registry/allowlist` — List Allowed Docker Hub Repositories

Response (`200 OK`):

```json
{ "allowlist": ["library/alpine", "library/postgres"] }
```

### `POST /v1/registry/allowlist` — Allow a Docker Hub Repository

Request JSON: `{"repo": "postgres:16"}` (normalized to `library/postgres`).

Response (`200 OK`): `{"repo": "library/postgres", "allowlist": [...]}`.

### `DELETE /v1/registry/allowlist?repo=<REPO>` — Remove a Docker Hub Repository

Response (`200 OK`): `{"repo": "library/postgres", "removed": true, "allowlist": [...]}`.

---

### `POST /v1/sandboxes/{id}/extend` — Extend Sandbox TTL

Request JSON: `{"ttl_s": 3600}` (`1..=limits.max_ttl_s`, uncapped when `limits.max_ttl_s = 0`, or `0` to disable expiry when `limits.allow_no_ttl = true`). Also accepts a finite `ttl_s` on a no-TTL sandbox to set a new expiry.

Response (`200 OK`): `{"sandbox_id": "sb-...", "expires_at": "2026-11-25T16:00:00Z"}` (or `"expires_at": "never"` when `ttl_s` is `0`).

---

### `POST /v1/sandboxes/{id}/tunnel?port=<PORT>` — Bidirectional TCP Tunnel to Guest

Opens a vsock `dial` stream to `arena-agent`, which connects to `127.0.0.1:<PORT>` first and falls back to `10.0.0.2:<PORT>`.
- On failure: returns `502 guest_port_closed` with the exact connection error.
- On success: responds with `HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n` and then splices raw TCP bytes bidirectionally over the existing mTLS/Unix stream until either side closes. Used by `arena forward`.

---

### `POST /v1/sandboxes/{id}/exec` — Execute Command (Streaming NDJSON)

Only one `exec` may run per sandbox at a time (`409 sandbox_busy` otherwise).

Request JSON:

```json
{
  "cmd": ["/bin/sh", "-c", "echo hello"],
  "cwd": "/work",
  "env": { "FOO": "bar" },
  "timeout_s": 60
}
```

Response (`200 OK`, `Content-Type: application/x-ndjson`, `Transfer-Encoding: chunked`):

Each chunked line is a JSON object:
- Output line: `{"stream":"stdout","data":"hello\n"}` (or `"stderr"`; invalid UTF-8 bytes become `U+FFFD`)
- Normal completion: `{"exit_code":0,"duration_ms":14}`
- Timeout: `{"exit_code":124,"duration_ms":60002}`
- Post-start disk quota breach: `{"error":{"code":"disk_quota","message":"rootfs allocated bytes exceeded rootfs_quota_bytes"}}` (the sandbox is destroyed before the stream closes)

---

### `PUT /v1/sandboxes/{id}/files?path=<URL_ENCODED_PATH>` — Write File Chunk

Writes up to `limits.max_write_bytes` (default 64 MiB) to `/work`, `/tmp`, `/run/secrets`, or `/root`.

Required / optional headers:
- `X-File-Sha256` (required): lowercase hex SHA-256 of the request body.
- `X-File-Mode` (optional, default `0644`): octal (leading `0`) or decimal file mode masked to `0o777`.
- `X-File-Offset` (optional, default `0`): byte offset. `0` truncates/creates the file; `> 0` seeks and writes without truncating.

Response (`200 OK`):

```json
{ "path": "/work/app.py", "wrote": 128, "offset": 0 }
```

---

### `GET /v1/sandboxes/{id}/files?path=<URL_ENCODED_PATH>&offset=0&max=67108864` — Read File Chunk

Reads up to `max` bytes (capped at `limits.max_read_bytes`, default 64 MiB) from any absolute guest path without `..` parent components.

Response (`200 OK`, `Content-Type: application/octet-stream`) with raw bytes in the body and headers:
- `X-File-Offset`
- `X-File-Size`
- `X-File-Eof` (`"true"` or `"false"`)
- `X-File-Sha256`

---

### `POST /v1/sandboxes/{id}/forward` — Forward Guest TCP Port

Request JSON:

```json
{ "guest_port": 8080 }
```

Response (`200 OK`):

```json
{ "host_bind": "127.0.0.1", "host_port": 37541, "guest_port": 8080 }
```

Returns `502 guest_port_closed` if the guest is not listening on `10.0.0.2:guest_port`. Repeated calls for the same `guest_port` return the existing active `host_port` instead of spawning duplicate helpers. Use `DELETE /v1/sandboxes/{id}/forward/{guest_port}` to remove a host-side forward early, or `POST /v1/sandboxes/{id}/tunnel?port=<PORT>` (used by `arena forward`) to reach guest `127.0.0.1` from remote clients. Forwarders are terminated automatically when the sandbox is destroyed.

---

### `DELETE /v1/sandboxes/{id}` — Destroy Sandbox

Idempotent. Syncs and unmounts any persistent ext4 volumes, terminates forward helpers and Firecracker, removes the cgroup and network namespace, and deletes the sandbox rootfs.

Response (`200 OK`):

```json
{ "destroyed": true, "existed": true, "persist_error": null }
```

---

### `POST /v1/images` — Publish Project Image

Uploads a packed context archive (`ARENAIMG1` header + `arena-context-v1` archive produced by `arena image build`) pinned to a published `parent` (`template@version`). Republishing the same `name:tag` atomically replaces it.

Response (`201 Created`): JSON `ImageManifest`.

---

## Error Format & Codes

Non-2xx responses return `application/json`:

```json
{ "error": { "code": "sandbox_busy", "message": "an exec is already running" } }
```

| HTTP | Code | Meaning |
|---:|---|---|
| `400` | `bad_request` | Invalid input, missing volume slots, duplicate name/volume, or malformed JSON/headers |
| `400` | `checksum_mismatch` | `X-File-Sha256` did not match payload |
| `400` | `machine_config_mismatch` | Requested `mem_mib` or `vcpu` differs from template snapshot |
| `403` | `forbidden` | Unix socket peer is not root and not in `auth.allowed_gids` |
| `404` | `unknown_template` | Template, template version, or image tag not found |
| `404` | `unknown_sandbox` | Sandbox ID does not exist (or is not yet/no longer `Running`) |
| `409` | `reflink_unsupported` | `state_dir` filesystem does not support `FICLONE` |
| `409` | `firecracker_version_mismatch` | Template's `firecracker_version` differs from `deploy/VERSION` |
| `409` | `sandbox_busy` | Another `exec` is currently running in this sandbox |
| `410` | `ttl_expired` | Sandbox TTL expired (sandbox is destroyed) |
| `413` | `file_too_large` | Body or requested read exceeds 64 MiB |
| `429` | `sandbox_limit` | `max_sandboxes`, `max_total_mem_mib`, or network slots exhausted |
| `502` | `guest_port_closed` | Dial to `10.0.0.2:guest_port` failed |
| `503` | `kvm_unavailable` | `/dev/kvm`, TSC clocksource, or kernel version check failed |
| `503` | `cache_unavailable` | Required host cache port did not respond |
| `504` | `agent_timeout` | Guest `arena-agent` did not answer in time |
| `507` | `disk_quota` | Rootfs allocated bytes exceeded `rootfs_quota_bytes` |

---

## Guest Vsock Protocol (`arena-agent`)

`arenad` connects to the Firecracker vsock Unix socket (`root/vsock.sock`), sends `CONNECT 52\n`, expects `OK <port>\n`, and then sends one newline-delimited JSON `GuestRequest` per connection:

- **Health:** `{"id":"1","op":"health"}` → `{"id":"1","type":"health","agent":"0.1.0","docker":true}`
- **Exec:** `{"id":"1","op":"exec","cmd":[...],"cwd":"/work","env":{},"timeout_s":60}` → stream of `{"id":"1","type":"stdout"|"stderr","data":"<base64>"}` followed by `{"id":"1","type":"exit","code":0}` (or `{"id":"1","type":"error","message":"..."}`)
- **WriteFile:** `{"id":"1","op":"write_file","path":"/work/a","size":5,"mode":420,"offset":0,"sha256":"..."}` followed immediately by `size` raw bytes → `{"id":"1","type":"ok","wrote":5}`
- **ReadFile:** `{"id":"1","op":"read_file","path":"/work/a","offset":0,"max":67108864}` → `{"id":"1","type":"file","size":5,"offset":0,"eof":true,"sha256":"..."}` followed immediately by `size` raw bytes
- **Dial:** `{"id":"1","op":"dial","port":4081}` → `{"id":"1","type":"connected"}` (followed by raw bidirectional TCP stream to guest `127.0.0.1:4081` or `10.0.0.2:4081`) or `{"id":"1","type":"error","message":"..."}`
