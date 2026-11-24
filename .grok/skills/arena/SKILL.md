---
name: arena
description: >
  Operate the arena Firecracker sandbox broker from any client: boot, shell,
  persist a guest directory, and build arenad on the Linux host.
  Use when the user says "arena", "arenad", "boot a sandbox",
  "arena shell", "arena ps", "persist a directory", or runs /arena.
---

# Arena

`arena` is the client. Build and run it on the machine you are on. `arenad` is the broker. It is Linux-only: it opens `/dev/kvm`, and the host kernel must be 6.1 or 6.18.

The client reads `~/.arena/config` on that machine. Host blocks use the same shape as ssh config, and the first matching value wins. With no host, `arena` uses the Unix socket. A named host uses mTLS. `arena ctx` sets the default host. Certs stay out of git; the host block points at the CA, the client cert, and the client key. Output is text. `--json` prints the API JSON.

Run `./target/debug/arena` from this repo until the binary is installed.

```bash
./target/debug/arena ps
./target/debug/arena create --template base --version 1.0.0 --name NAME --ttl 300 --persist work:/work
./target/debug/arena shell NAME
./target/debug/arena exec NAME -- CMD
./target/debug/arena destroy NAME
```

A command takes a name, the long `sb-` id, or a unique prefix. `shell` is a raw terminal: Ctrl-C goes to the guest, and `clear`, `top`, and `htop` can run. Leave with `exit` or Ctrl-D. Restart the client process to pick up a new binary. `forward` binds `127.0.0.1`.

A restored snapshot keeps that template's vCPU and memory. Leave `--mem` and `--vcpu` off. The sample host config sets `default_ttl_s` to 1800. Use a short `--ttl` for a check, then destroy that sandbox. Leave sandboxes you did not create.

## Persistent directory

`--persist NAME:DIR` may be repeated. Destroy, including TTL expiry, tars that guest directory to `{state_dir}/volumes/NAME` and the next create with the same NAME copies it back. The cap is 1 GiB. The sample `state_dir` is `/var/lib/arena`. The first create leaves the image directory as it is when that host directory does not exist yet.

This is a copy at those two points. A restored snapshot cannot gain a disk. A crash before a successful save keeps the previous host copy. A failed save still destroys the sandbox, and the CLI prints `arena: persistent directory was not saved:`. Destroy deletes the sandbox rootfs. The volume directory stays.

## Guest network

After boot, arenad sets `eth0` to `10.0.0.2/24` via `10.0.0.1`. DNS, the apt proxy (`http://10.0.0.1:3128`), and the Docker mirror (`http://10.0.0.1:5000`) are that address. The guest reaches the host only on the forwarded cache ports. The host allowlist decides which registry repos can be pulled. Last-used eviction of that cache is the item in `BACKLOG.md`.

## Build

On the client, `cargo fmt` (no `--edition`), then `cargo test --lib` and `cargo build --bin arena`.

Build `arenad` on the Linux host that will run it, from `Cargo.toml`, `Cargo.lock`, and `src`. Install that binary and restart arenad only after `arena ps` shows no sandboxes. Restart kills every guest in that cgroup. When the client `tar` is macOS libarchive, set `COPYFILE_DISABLE=1` so the archive has no Apple headers.
