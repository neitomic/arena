#!/bin/sh
# Build an Ubuntu 24.04 noble rootfs tree for a Firecracker guest.
# Usage: mmdebstrap.sh <output-dir> [package...]
# Docker's apt repo is added in the chroot. The guest agent binary is copied
# from ARENA_AGENT (default: ./target/release/arena-agent).
set -eu
out=${1:?output directory}
shift || true
if [ "$#" -eq 0 ]; then
  set -- git curl ca-certificates docker-ce docker-ce-cli containerd.io \
    docker-buildx-plugin docker-compose-plugin iptables systemd systemd-sysv \
    iproute2
fi
agent=${ARENA_AGENT:-target/release/arena-agent}
root=$(CDPATH= cd -- "$(dirname "$0")" && pwd)

mkdir -p "$out"
mmdebstrap --variant=apt noble "$out" \
  --include=ca-certificates,curl,gnupg \
  --customize-hook='chroot "$1" install -d /etc/apt/keyrings' \
  --customize-hook='chroot "$1" curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc' \
  --customize-hook='chroot "$1" sh -c "echo deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable > /etc/apt/sources.list.d/docker.list"'

chroot "$out" apt-get update
chroot "$out" apt-get install -y "$@"

install -D -m 0644 "$root/daemon.json" "$out/etc/docker/daemon.json"
install -D -m 0644 "$root/resolv.conf" "$out/etc/resolv.conf"
install -D -m 0644 "$root/eth0.network" "$out/etc/systemd/network/10-eth0.network"
install -D -m 0644 "$root/01arena-proxy" "$out/etc/apt/apt.conf.d/01arena-proxy"
install -D -m 0644 "$root/pip.conf" "$out/etc/pip.conf"
install -D -m 0644 "$root/npmrc" "$out/etc/npmrc"
install -D -m 0644 "$root/environment" "$out/etc/environment"
install -D -m 0644 "$root/cargo-config.toml" "$out/.cargo/config.toml"
install -D -m 0644 "$root/cargo-config.toml" "$out/root/.cargo/config.toml"
install -D -m 0644 "$root/arena-agent.service" "$out/etc/systemd/system/arena-agent.service"
install -D -m 0644 "$root/docker-http-proxy.conf" "$out/etc/systemd/system/docker.service.d/http-proxy.conf"
rm -f "$out/etc/cargo/config.toml"
if [ -f "$agent" ]; then
  install -D -m 0755 "$agent" "$out/usr/local/bin/arena-agent"
fi
ln -sf /dev/null "$out/etc/systemd/system/systemd-timesyncd.service"
ln -sf /dev/null "$out/etc/systemd/system/systemd-networkd-wait-online.service"
chroot "$out" systemctl enable systemd-networkd arena-agent docker || true
mkdir -p "$out/work" "$out/run/secrets"
chmod 0700 "$out/run/secrets"
chattr +i "$out/etc/resolv.conf" || true
