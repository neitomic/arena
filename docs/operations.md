# Host Operations & Template Building

This guide covers setting up a Linux KVM host for `arenad`, deploying updates, configuring mTLS, and building Firecracker templates with ext4 volume slots.

## 1. Host Prerequisites

`arenad` runs startup checks (`runtime::startup_checks`) and refuses to start unless these are satisfied:

- **Linux x86_64 host kernel `6.1.x` or `6.18.x`** (Firecracker-supported lines).
- **`/dev/kvm`** accessible (KVM API version 12).
- **TSC clocksource** on x86_64 (`/sys/devices/system/clocksource/clocksource0/current_clocksource == tsc`).
- **XFS or btrfs with reflink support** mounted at `paths.state_dir` (e.g. `/var/lib/arena`).
- **Binaries installed on host:**
  - Firecracker & `jailer` matching [`deploy/VERSION`](../deploy/VERSION) (`v1.12.1`) at `/usr/local/bin/firecracker` and `/usr/local/bin/jailer`.
  - `mkfs.ext4` (`e2fsprogs`), `ip` (`iproute2`), `nft` (`nftables`), `sysctl`.
- **Host user/group:**
  - `VM_UID = 11000`, `VM_GID = 11000` (used by `jailer` and `tap0`).
  - API socket group matching `auth.allowed_gids` (default `arena-agents`).

## 2. Build & Install Binaries

Build on a Linux `x86_64` machine (glibc matching your host/guest, e.g. Ubuntu 24.04 glibc 2.39):

```bash
cargo test --all-targets
cargo build --release --bins
```

> When tarring source from macOS to transfer to a Linux host, set `COPYFILE_DISABLE=1` to avoid AppleDouble (`._*`) metadata files.

Check that no sandboxes are running (`arena ps`) before replacing `arenad` (a daemon restart drains/stops active sandboxes):

```bash
install -m 0755 target/release/arenad /usr/local/bin/arenad
install -m 0755 target/release/regallow /usr/local/bin/regallow
install -m 0755 target/release/arena-agent /usr/local/bin/arena-agent
install -m 0755 target/release/template-build /usr/local/bin/template-build
install -m 0755 target/release/arena-gc /usr/local/bin/arena-gc
```

Install configs and systemd units from [`deploy/`](../deploy/):

```bash
install -d /etc/arena /var/log/arenad
install -m 0644 deploy/arena.toml /etc/arena/arena.toml
install -m 0644 deploy/squid.conf /etc/arena/squid.conf
install -m 0644 deploy/dnsmasq.conf /etc/arena/dnsmasq.conf
install -m 0644 deploy/athens.toml /etc/arena/athens.toml
install -m 0644 deploy/verdaccio.yaml /etc/arena/verdaccio.yaml
install -m 0755 deploy/dnsmasq-upstreams.sh /usr/local/bin/dnsmasq-upstreams.sh
install -m 0755 deploy/devpi-ensure-init /usr/local/bin/devpi-ensure-init

cp deploy/*.service deploy/*.timer /etc/systemd/system/
nft -f deploy/nft/host.nft
systemctl daemon-reload
systemctl enable --now arenad-net arenad-dns arenad-squid arenad-registry arenad-regallow arenad arena-gc.timer
```

> If you only run a subset of host caches (e.g. without `devpi`/`verdaccio`/`athens`/`crates`), pass `--allow-degraded` to `arenad` in `arenad.service` so startup skips probing unused cache ports.

### Long-Running Sandboxes (`[limits]`)

By default, sandboxes expire after `default_ttl_s = 1800` (30m), `max_ttl_s = 7200` (2h), and no-TTL sandboxes are disabled (`allow_no_ttl = false`). To allow long-lived sandboxes on a host, update `/etc/arena/arena.toml` and restart `arenad`:

```toml
[limits]
default_ttl_s = 1800
max_ttl_s = 604800   # e.g. 7 days (or 0 to uncap finite TTLs)
allow_no_ttl = true  # allow --no-ttl / --ttl never / ttl_s = 0
```

No-TTL sandboxes run until explicitly destroyed with `arena destroy` (or until `arenad` stops/restarts, which drains running sandboxes and unmounts persistent volumes cleanly).

## 3. Configure mTLS for Remote Clients

Generate a CA, server certificate, and client certificate with `arena tls init`:

```bash
arena tls init --dir ./tls --san 198.51.100.10 --san arenad.internal
```

- Keep `ca.key` private and out of git.
- Copy `server.crt`, `server.key` (`0600`), and `ca.crt` to `/etc/arena/` on the host and add `[tcp]` + `[tls]` to `/etc/arena/arena.toml`:

```toml
[tcp]
listen = "0.0.0.0:7443"

[tls]
cert = "/etc/arena/server.crt"
key = "/etc/arena/server.key"
client_ca = "/etc/arena/ca.crt"
```

- Copy `ca.crt`, `client.crt`, and `client.key` (`0600`) to client machines and point `~/.arena/config` at them.
- Restart `arenad`: `systemctl restart arenad`.

## 4. Building & Publishing Templates (with Ext4 Volume Slots)

### Step A: Build the Rootfs Tree

Use [`guest/rootfs/mmdebstrap.sh`](../guest/rootfs/mmdebstrap.sh) to create an Ubuntu 24.04 (`noble`) rootfs tree with Docker CE, `arena-agent`, and cache proxy configs:

```bash
ARENA_AGENT=/usr/local/bin/arena-agent ./guest/rootfs/mmdebstrap.sh /tmp/rootfs-tree
# Mask systemd-networkd-wait-online so snapshot boot doesn't stall 120s waiting on DHCP/link
ln -sf /dev/null /tmp/rootfs-tree/etc/systemd/system/systemd-networkd-wait-online.service
```

Create a 16 GiB sparse ext4 image from the tree:

```bash
truncate -s 16G /tmp/rootfs.ext4
mkfs.ext4 -F -L sandbox-root -d /tmp/rootfs-tree /tmp/rootfs.ext4
```

### Step B: Boot Builder Firecracker & Take Snapshot with Volume Slots

Generate the 4 sparse placeholder drives (`vol0.ext4`..`vol3.ext4`, 4 GiB logical / 0 blocks allocated) in the builder jail root:

```bash
template-build volume-drives --slots 4 --dir "$JAIL_ROOT"
chown 11000:11000 "$JAIL_ROOT/rootfs.ext4" "$JAIL_ROOT"/vol*.ext4
chmod 0600 "$JAIL_ROOT/rootfs.ext4" "$JAIL_ROOT"/vol*.ext4
```

Configure Firecracker on `$JAIL_ROOT/api.sock`:
- `PUT /boot-source` using [`guest/kernel/cmdline`](../guest/kernel/cmdline)
- `PUT /machine-config` (`vcpu_count`, `mem_size_mib` matching `template.toml`)
- `PUT /drives/rootfs` (`path_on_host: "/rootfs.ext4"`, `is_root_device: true`)
- `PUT /drives/vol0` .. `PUT /drives/vol3` (using the JSON emitted by `template-build volume-drives`)
- `PUT /network-interfaces/eth0` (`guest_mac: "06:fc:00:00:00:02"`, `host_dev_name: "tap0"`)
- `PUT /vsock` (`guest_cid: 3`, `uds_path: "/vsock.sock"`)
- `PUT /actions` (`InstanceStart`)

Wait for `arena-agent` vsock `health` to report `"docker": true`, optionally run [`guest/rootfs/smoke.sh`](../guest/rootfs/smoke.sh) inside the guest, then pause and snapshot:

```bash
curl --unix-socket "$JAIL_ROOT/api.sock" -X PATCH http://localhost/vm \
  -H "Content-Type: application/json" -d '{"state":"Paused"}'
curl --unix-socket "$JAIL_ROOT/api.sock" -X PUT http://localhost/snapshot/create \
  -H "Content-Type: application/json" \
  -d '{"snapshot_type":"Full","snapshot_path":"/snapshot","mem_file_path":"/mem"}'
```

### Step C: Publish the Template

```bash
template-build publish \
  --spec images/base/template.toml \
  --state-dir /var/lib/arena \
  --kernel /path/to/vmlinux \
  --agent /usr/local/bin/arena-agent \
  --rootfs "$JAIL_ROOT/rootfs.ext4" \
  --snapshot "$JAIL_ROOT/snapshot" \
  --mem "$JAIL_ROOT/mem" \
  --volume-slots 4
```

- Published templates are immutable; bump `version` in `template.toml` (semver) for new builds.
- `arenad` automatically picks the highest non-prerelease semver version when `--version` is omitted.
- Templates published with `--volume-slots 0` (legacy) continue booting without `--persist` and return a clear error if `--persist` is requested.

## 5. Registry Allowlist, Metrics & GC

### Allowing Docker Hub Repositories
Templates automatically append their `[docker].images` to `{state_dir}/registry/allowlist` on publish. You can view, add, or remove repositories remotely from any configured `arena` client over mTLS:

```bash
arena registry list
arena registry allow postgres redis
arena registry remove redis
```

If `arenad-regallow` reads an allowlist file outside `paths.state_dir`, set `paths.registry_allowlist = "/var/lib/arena/registry/allowlist"` in `/etc/arena/arena.toml`. To edit the file directly on the Linux host without going through `arenad`, pass `--state-dir /var/lib/arena`.

### Prometheus Metrics
`arenad` exposes Prometheus metrics on `http://127.0.0.1:9099`:
- `arena_sandbox_create_seconds` / `arena_sandbox_ready_seconds` (histograms)
- `arena_sandboxes` (gauge)
- `arena_rootfs_allocated_bytes{sandbox_id=...}` (gauge)
- `arena_registry_requests_total{result="allow|deny"}` (counter, merged from `regallow`)
- `arena_bytes_copied_total` (counter)

### Garbage Collection (`arena-gc`)
Runs daily via `arena-gc.timer` (or manually via `arena-gc --state-dir /var/lib/arena`):
1. Sets `/run/arena/registry.readonly`, waits for in-flight `regallow` requests, stops `arenad-registry`, evicts oldest repos when `docker/registry/v2` exceeds `registry_cap` (50 GiB), runs `registry garbage-collect --delete-untagged`, and guarantees restart + flag removal via a `Drop` guard.
2. Trims `crates`, `athens/modules`, and `verdaccio/storage` (`.tgz` only) oldest-mtime-first under `lang_cap` (10 GiB).
3. Stops and rebuilds `devpi/server` if over `devpi_cap` (10 GiB).
4. Keeps the 3 newest versions of each template plus any versions pinned by live sandboxes or published project images.
5. Removes stale `sandboxes/sb-*` directories older than 24h (skipping any live sandbox whose cgroup or Firecracker process is still active).

### Manual Recovery (`arenad reclaim`)
After an unclean host crash, `arenad` runs `reclaim` automatically at startup. You can also invoke it manually when `arenad` is stopped:

```bash
arenad reclaim --config /etc/arena/arena.toml
```

This kills leftover sandbox cgroups and `arenad fwd` processes, deletes `sb-*` network namespaces, and cleans `jails/firecracker` and `sandboxes` (leaving `templates/`, `images/`, and `volumes/*.ext4` intact).
