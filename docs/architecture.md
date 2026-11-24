# Architecture & Security Model

Arena separates untrusted workload execution from host control using Firecracker hardware virtualization, Linux namespaces, cgroups v2, `nftables`, and opaque block storage.

## Process & Trust Boundaries

1. **`arenad` (Host Broker)**
   - The only process that opens `/dev/kvm`, talks to Firecracker's `api.sock`, manages network namespaces, and speaks to `arena-agent` over vsock.
   - Authenticates clients in one of two ways:
     - **Local Unix socket** (`/run/arena/api.sock`, mode `0660`): verifies `SO_PEERCRED` (`uid == 0`, primary `gid` in `auth.allowed_gids`, or supplementary group membership from `/proc/<pid>/status` verified against `/proc/<pid>/stat` starttime and real `Uid:`).
     - **Remote TCP** (`tcp.listen`): requires **mutual TLS** (`rustls` `WebPkiClientVerifier`) with a client certificate signed by `tls.client_ca`. Listening on TCP without `tls.cert`, `tls.key`, and `tls.client_ca` is refused at startup.
   - Enforces concurrency caps (`MAX_CONNS = 128`), request body/header/line limits, and socket read/write timeouts.

2. **MicroVM Jail (`jailer` + Firecracker)**
   - Every sandbox runs inside its own `jailer` chroot (`{state_dir}/jails/firecracker/{id}/root`) under unprivileged `VM_UID:VM_GID` (`11000:11000`), in a new PID namespace (`--new-pid-ns`), with Firecracker's default seccomp filter enabled and `RLIMIT_NOFILE=4096`.
   - Per-sandbox cgroup v2 under `/sys/fs/cgroup/system.slice/arenad.service/{id}` enforces:
     - `cpu.max = (vcpu * 100000) 100000`
     - `memory.max = mem_mib * 1 MiB + 512 MiB` (overhead for VMM)
     - `memory.swap.max = 0` (when swap accounting is available)
   - Template artifacts (`vmlinux`, `snapshot`, `mem`) are hardlinked read-only (`0444`, owned by `root`). Per-sandbox `rootfs.ext4` and volume images are `0600` owned by `11000:11000`.

3. **Guest Agent (`arena-agent`)**
   - Runs inside the microVM listening on `AF_VSOCK` port `52`.
   - Write API (`write_file`) restricts destinations to `/work`, `/tmp`, `/run/secrets`, and `/root` using canonicalized ancestor resolution, `O_NOFOLLOW`, and FD-based `file.set_permissions`.
   - Exec commands run in their own process group (`process_group(0)`), stream stdout/stderr chunks on 50ms flush intervals, drain pipe buffers after exit, and `SIGKILL` the entire process group on timeout.

## Network Isolation

Each sandbox receives a dedicated network namespace (`/run/netns/{id}`) and slot `N` (`0..max_sandboxes`) mapped onto `10.200.0.0/16` in `/30` pairs:

- Host veth `vh{N}`: `10.200.{third}.{4k+1}/30`
- Namespace veth `vg{N}`: `10.200.{third}.{4k+2}/30`
- Inside the namespace: `tap0` (`10.0.0.1/24`, owned by `11000:11000`, `vnet_hdr`) connects to guest `eth0` (`10.0.0.2/24`, MAC `06:fc:00:00:00:02`).

Default-deny `nftables` policies inside the sandbox namespace (`table ip sandbox` and `table ip6 sandbox6`):
- Drops all IPv6 traffic (except `lo`) and cloud metadata (`169.254.169.254`).
- Allows `tap0` → `vg{N}` **only** after DNATing `10.0.0.1` to the host dummy interface `sbsvc` (`172.16.0.1`) on the 7 cache/proxy ports, SNATed to `vg{N}`:

| Port | Proto | Host Service | Purpose |
|---:|---|---|---|
| `53` | TCP/UDP | `arenad-dns` (`dnsmasq`) | Sandbox DNS forwarder |
| `3000` | TCP | `arenad-athens` | Go module proxy (`GOPROXY`) |
| `3080` | TCP | `arenad-crates` | crates.io sparse index cache |
| `3128` | TCP | `arenad-squid` | apt HTTP cache (`archive.ubuntu.com`, `security.ubuntu.com`, `download.docker.com`) |
| `3141` | TCP | `arenad-devpi` | PyPI mirror (`pip`) |
| `4873` | TCP | `arenad-verdaccio` | npm mirror |
| `5000` | TCP | `arenad-regallow` → `arenad-registry` | Docker Hub pull-through mirror with repository allowlist |

Host-side `deploy/nft/host.nft` additionally restricts `172.16.0.1` to `lo` and `vh*` on those ports and blocks forwarding to/from `172.16.0.1`.

### Registry Allowlist Proxy (`regallow`)
- Accepts only `GET` and `HEAD` requests with empty bodies (`read_request_limited(..., 0)`).
- Rejects path traversal (`..`, `//`, `%`, `\`, control chars), `/v2/_catalog`, `/blobs/uploads`, and multi-segment manifest/blob references.
- Re-encodes query strings and strips `Authorization` headers before forwarding to `127.0.0.1:5001`.
- Honors `/run/arena/registry.readonly` (returns `503`) during `arena-gc` runs and atomically publishes counters to `/run/arena/registry.counters` for Prometheus scraping.

### Port Forwarding (`arenad fwd`)
- `POST /v1/sandboxes/{id}/forward` binds `127.0.0.1:0` on the host, spawns `arenad fwd --netns /run/netns/{id} --guest-port PORT` with the listener on FD 3, closes the parent's copy of the FD, and enters the sandbox netns via `setns(CLONE_NEWNET)` to tunnel to `10.0.0.2:PORT`.
- Helper `Child` handles are tracked on `Sandbox::forward_children` and killed + reaped during `teardown`.

## Storage, Snapshots & Persistent Volumes

### Templates & Reflink Rootfs
- `{state_dir}` must live on **XFS or btrfs** with reflink (`FICLONE`) support (verified at `arenad` startup).
- Templates under `{state_dir}/templates/{name}/{version}/` are immutable once published via `renameat2(RENAME_NOREPLACE)` and copied using `SEEK_DATA`/`SEEK_HOLE` sparse copy so 16 GiB logical rootfses keep ~1 GiB allocated.
- On `create`, `rootfs.ext4` is cloned instantaneously via `FICLONE`. Firecracker restores `/snapshot` + `/mem` + `/rootfs.ext4`, then `arenad` brings up guest `eth0` via vsock.
- Rootfs disk usage (`st_blocks * 512`) is checked against `limits.rootfs_quota_bytes` (default 12 GiB; warn at 80%, destroy above 100%).

### Persistent Volumes (Sparse ext4 `virtio-blk`)
- Firecracker v1.12 snapshots freeze the attached `virtio-blk` device set. Templates built with `--volume-slots N` (default `4`, max `8`) bake secondary placeholder drives `/vol0.ext4`..`/vol{N-1}.ext4` (`/dev/vdb`..`/dev/vde`) of fixed logical size `volume_bytes` (default `4 GiB`) into the snapshot.
- On `create --persist NAME:DIR`:
  1. `arenad` validates `persists.len() <= manifest.volume_slots` and checks exclusivity across all `Creating`/`Running`/`Destroying` sandboxes under a single lock.
  2. For each requested volume, `volume::ensure_ext4` verifies `{state_dir}/volumes/{NAME}.ext4` (or creates a `0600` sparse file and formats it with `mkfs.ext4 -F -q -m 0 -E nodiscard,lazy_itable_init=0,lazy_journal_init=0`), sets `VM_UID:VM_GID` `0600`, and hardlinks it to `jail_root/vol{i}.ext4`.
  3. Unused slots receive zero-block sparse placeholders in `sandbox_dir/vol{i}.ext4` (deleted on teardown).
  4. After VM resume (and after `--image` context copy), the guest runs `blockdev --flushbufs /dev/vdX` to drop any stale snapshot page cache, seeds a freshly formatted volume from existing guest files at `DIR` if non-empty, and mounts `/dev/vdX` at `DIR` (`ext4`, `noatime`).
- On `destroy`, TTL expiry, or graceful `arenad` shutdown (`SIGTERM`/`SIGINT`), `arenad` runs `sync && umount` inside the guest before killing Firecracker. The host **never mounts or unpacks** guest filesystems; crashes recover cleanly via ext4 journaling.

### Sandbox Lifecycle State Machine
`App::sandboxes` tracks every sandbox as `Creating` → `Running` → `Destroying`:
- `create` atomically checks quotas/names/volumes, allocates a network slot, and inserts a `Creating` reservation before launching Firecracker. Failed launches tear down before releasing the reservation.
- `destroy` atomically transitions `Running` → `Destroying` so concurrent `DELETE`, TTL reaper, and quota enforcement never collide. Teardown kills/reaps forward helpers and `firecracker`, removes the cgroup directory, deletes the netns/veth, removes jail and sandbox directories, and only then removes the map entry.
