# Arena

A minimal, dependency-light Firecracker microVM sandbox broker and CLI written in Rust.

`arenad` runs on a Linux KVM host and boots isolated Docker-capable microVMs from immutable snapshots in sub-second time. `arena` is the cross-platform CLI (macOS or Linux) that drives `arenad` over a local Unix socket or remote mTLS TCP.

```text
  arena CLI (macOS / Linux)
      │  Unix socket (SO_PEERCRED) or TCP + mTLS
      ▼
  arenad (Linux KVM host)
      ├── jailer + Firecracker microVM (VM_UID 11000, cgroup v2, PID ns)
      │     ├── /rootfs.ext4  (XFS/btrfs reflink from immutable template)
      │     ├── /vol0..3.ext4 (opaque sparse ext4 virtio-blk persistent volumes)
      │     └── vsock :52 ──► arena-agent (exec, read/write files, health)
      ├── per-sandbox netns + nftables (default-deny egress)
      │     └── DNAT 10.0.0.1 ──► 172.16.0.1 (sbsvc host caches + regallow)
      └── arenad fwd helpers (on-demand 127.0.0.1 port forwards)
```

## Binaries

| Binary | Platform | Role |
|---|---|---|
| `arena` | macOS / Linux | Client CLI (`create`, `ps`, `templates`, `images`, `shell`, `exec`, `write`, `read`, `forward`, `extend`, `destroy`, `image`, `registry`, `ctx`, `skill`, `tls`, `--help`) |
| `arenad` | Linux | Host sandbox broker, HTTP/mTLS API server, TCP tunnel & `fwd` helper, TTL/quota reaper, Prometheus metrics (`127.0.0.1:9099`), `reclaim` |
| `arena-agent` | Linux (guest) | In-guest vsock server (port 52) handling `health`, streaming `exec`, `write_file`, `read_file`, and loopback/eth0 TCP `dial` |
| `regallow` | Linux | Pull-through Docker registry allowlist proxy (`172.16.0.1:5000` → `127.0.0.1:5001`) |
| `template-build` | Linux | Renders guest config trees, generates volume drive definitions, and atomically publishes immutable templates |
| `arena-gc` | Linux | Daily garbage collector for registry cache, language caches, old templates, and stale sandbox directories |

## Quickstart (Client)

### 1. Build the CLI

```bash
cargo build --bin arena
# Binary at ./target/debug/arena (or use --release)
```

### 2. Configure a Remote Host (`~/.arena/config`)

`~/.arena/config` uses SSH-config syntax (first matching value wins). Omit a host block to use the local Unix socket (`/run/arena/api.sock`).

```sshconfig
Host sandbox
    HostName 198.51.100.10
    Port 7443
    TlsCa ~/certs/ca.crt
    TlsCert ~/certs/client.crt
    TlsKey ~/certs/client.key
```

Select a default host context (like `kubectx`):

```bash
arena ctx            # list configured hosts
arena ctx sandbox    # set default host
arena ctx -          # switch to previous host
```

### 3. Run Sandboxes

```bash
# List running sandboxes, published templates, and project images
arena ps
arena templates
arena images

# Create a sandbox from the latest stable version of a template
# --ttl accepts seconds or durations (30m, 24h, 7d, 1h30m), or --no-ttl / --ttl never (requires host limits.allow_no_ttl = true)
arena create --template base --name demo --ttl 10m

# Create with persistent sparse ext4 volumes (up to template volume_slots, default 4)
arena create --template base --version 1.1.0 --name dev --ttl 24h \
  --persist work:/work \
  --persist cache:/root/.cache

# Create a long-lived sandbox with no expiry (when host sets limits.allow_no_ttl = true)
arena create --template base --name long-dev --no-ttl --persist work:/work

# Extend a running sandbox's TTL (or remove expiry with --no-ttl / never)
arena extend dev 2h
arena extend dev --no-ttl

# Open an interactive raw terminal (Ctrl-C goes to guest; exit or Ctrl-D leaves)
arena shell dev

# Run a command with live streaming output
arena exec dev --cwd /work -- sh -c 'lsblk && docker info --format "{{.ServerVersion}}"'

# Copy files in and out
arena write dev /work/app.py ./app.py
arena read dev /work/app.py > ./app.out.py

# Tunnel a guest TCP port (127.0.0.1 or eth0) directly to your local machine over mTLS
arena forward dev 14081:4081

# Manage the Docker Hub pull-through allowlist remotely
arena registry list
arena registry allow postgres redis
arena registry remove redis

# Destroy (cleanly unmounts persistent volumes, keeps {state_dir}/volumes/NAME.ext4)
arena destroy dev
```

Sandboxes can be addressed by `--name`, full `sb-...` ID, or any unique prefix. Add `--json` to any command to output raw API JSON.

### 4. Build & Boot Project Images

Snapshot a local project directory (excluding `.git`, `target`, `node_modules`, `.venv`, `__pycache__`) on top of a pinned base template:

```bash
arena image build myapp:feature-auth --from base@1.1.0 --context .
arena create --image myapp:feature-auth --name auth-test --ttl 600
```

### 5. Install the Agent Skill

The operator skill ([`skills/arena/SKILL.md`](skills/arena/SKILL.md)) is embedded in the `arena` binary so coding agents (Claude Code, Codex, Grok, Antigravity, etc.) can learn how to operate Arena immediately after install:

```bash
# Auto-detect installed agent directories (~/.agents / Antigravity, ~/.claude, ~/.codex, ~/.grok)
arena skill install

# Or target specific agents / all of them / a custom skills directory
arena skill install --target all
arena skill install --target antigravity --target claude --target codex
arena skill install --dir ~/.gemini/config/skills

# Inspect or remove the skill
arena skill show
arena skill uninstall --target all
```

## Documentation

- [Architecture & Security Model](docs/architecture.md) — isolation layers, networking, sparse ext4 volumes, snapshot lifecycle, and trust boundaries.
- [Host Operations & Template Building](docs/operations.md) — Linux host requirements, building/deploying `arenad`, mTLS setup, building Firecracker templates with volume slots, metrics, and GC.
- [HTTP & Vsock API Reference](docs/api.md) — all `arenad` HTTP endpoints, error codes, streaming NDJSON protocol, and guest vsock messages.
- [Backlog](BACKLOG.md) — tracked future improvements.

## License

[MIT](LICENSE)
