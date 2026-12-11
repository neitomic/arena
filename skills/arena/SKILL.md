---
name: arena
description: >
  Operate the arena Firecracker sandbox broker from any client: boot microVMs,
  open a shell, run commands, transfer files, forward ports, persist ext4
  volumes, build project images, and deploy arenad on a Linux KVM host.
  Use when the user mentions "arena", "arenad", "boot a sandbox",
  "arena shell", "arena ps", "persist a volume", or runs /arena.
---

# Arena

`arena` is the cross-platform client CLI (macOS or Linux). `arenad` is the Linux-only Firecracker broker (`/dev/kvm`, host kernel 6.1 or 6.18, XFS or btrfs `state_dir`).

## Configuration & Context

`arena` reads `~/.arena/config` (SSH-config syntax; first matching value wins). With no host configured, it uses the local Unix socket (`/run/arena/api.sock`). Named hosts connect over mTLS (`TlsCa`, `TlsCert`, `TlsKey`).

```bash
arena ctx            # list configured hosts
arena ctx sandbox    # set default host
arena ctx -          # switch to previous host
```

Output is plain text by default; add `--json` to print raw API JSON. If running from a source checkout before installing `arena` into `PATH`, use `./target/debug/arena` (or `./target/release/arena`).

## Common Commands

```bash
arena --help
arena ps
arena templates
arena images
arena create --template base --name NAME --ttl 30m --persist work:/work
arena create --template base --name NAME --no-ttl --persist work:/work
arena extend NAME 24h
arena extend NAME --no-ttl
arena shell NAME
arena exec NAME --cwd /work -- CMD...
arena write NAME /work/file.txt ./local.txt
arena read NAME /work/file.txt > ./out.txt
arena forward NAME 8080                # binds 127.0.0.1:8080 locally -> guest:8080
arena forward NAME 14081:4081          # binds 127.0.0.1:14081 locally -> guest:4081
arena registry list                    # view Docker Hub allowlist on the broker
arena registry allow postgres redis    # allow Docker Hub repos remotely
arena registry remove redis
arena destroy NAME
```

- Sandboxes can be addressed by `--name`, full `sb-...` ID, or any unique prefix.
- `shell` opens a raw interactive terminal (Ctrl-C goes to the guest; `clear`, `top`, `htop` work; leave with `exit` or Ctrl-D).
- `exec` streams stdout/stderr live. Only one `exec` runs per sandbox at a time (`409 sandbox_busy`).
- `forward` binds on **this client machine** (`127.0.0.1` by default, override with `--bind`) and tunnels TCP over mTLS → `arenad` → guest vsock (`arena-agent` dials `127.0.0.1:<port>` first, then `10.0.0.2:<port>`). Stop with Ctrl-C; no stale host-side forwarders are left behind.
- `--ttl` and `extend` accept seconds or duration suffixes (`s`, `m`, `h`, `d`, `w`, and compounds like `1h30m`, `7d`), or `0`/`never` (same as `--no-ttl`). No-TTL sandboxes require `limits.allow_no_ttl = true` in `/etc/arena/arena.toml` on the host; `extend NAME DUR` resets the TTL from now (up to `limits.max_ttl_s`, or uncapped if `max_ttl_s = 0`).
- `registry list|allow|remove` talks to `arenad` remotely over mTLS (pass `--state-dir DIR` only when editing the file locally on the Linux host).
- Restored snapshots keep their template's `vcpu` and `mem_mib`; leave `--mem` and `--vcpu` unset.
- Use a short `--ttl` for quick checks and destroy test sandboxes when finished; only use `--no-ttl` when the user wants a long-lived sandbox. Leave sandboxes you did not create running.

## Project Images

Pack a local project directory (skipping `.git`, `target`, `node_modules`, `__pycache__`, `.venv`, `venv`) on top of a pinned template:

```bash
arena image build myapp:feature --from base@1.1.0 --context .
arena create --image myapp:feature --name NAME --ttl 600
```

## Persistent Volumes (Sparse ext4 `virtio-blk`)

- `--persist NAME:DIR` may be repeated up to the template's `volume_slots` (default 4).
- Each volume is an opaque sparse ext4 image at `{state_dir}/volumes/NAME.ext4` (4 GiB default) hardlinked into the jail (`/vol0.ext4`..`/vol3.ext4`) and mounted inside the guest at `DIR` (`/dev/vdb`..`/dev/vde`, `ext4`, `noatime`). The host never mounts or extracts the filesystem.
- First create formats `NAME.ext4` and seeds it from existing files at `DIR` before mounting.
- Writes persist live and survive crashes via ext4 journaling. Destroy (including TTL expiry and graceful `arenad` stop) syncs and unmounts `DIR`, deletes the sandbox rootfs, and keeps `NAME.ext4`.
- Only one live sandbox can attach a given volume `NAME` at a time.
- Legacy templates with `volume_slots = 0` still boot without `--persist`; rebuild with `template-build volume-drives` and `template-build publish --volume-slots 4` to enable `--persist`.

## Guest Network

After snapshot resume, `arenad` configures `eth0` as `10.0.0.2/24` via `10.0.0.1`. Outbound IP traffic is default-deny (rejected immediately with TCP RST / ICMP admin-prohibited so disallowed hosts fail fast instead of hanging) except DNAT to host caches on `10.0.0.1`:
- DNS (`:53`), Squid proxy (`http://10.0.0.1:3128` — allows apt repos, `ghcr.io`, and PyPI), PyPI cache (`:3141`), npm (`:4873`), Go (`:3000`), crates.io (`:3080`), Docker Hub mirror (`http://10.0.0.1:5000`, filtered by `regallow` allowlist).
- Inside the guest, `dockerd` uses `http://10.0.0.1:5000` for Docker Hub (manage via `arena registry list|allow|remove`) and `http://10.0.0.1:3128` for `ghcr.io` pulls (`NO_PROXY` excludes local & Docker bridge ranges so Compose container-to-container traffic is unaffected).

## Build & Deploy

- Client: `cargo fmt`, `cargo test --lib`, `cargo build --bin arena`.
- Host (`arenad`, `regallow`, `arena-agent`, `template-build`, `arena-gc`): build on Linux x86_64 from `Cargo.toml`, `Cargo.lock`, `src`, `deploy`, `guest`, `images`. When tarring from macOS, set `COPYFILE_DISABLE=1` so no Apple metadata headers are included.
- Verify `arena ps` shows no active sandboxes before restarting `arenad`.
