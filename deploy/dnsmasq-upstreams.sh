#!/bin/sh
# Copy the host's real resolvers into dnsmasq's servers-file.
# Skip the systemd stub 127.0.0.53. Fall back to 1.1.1.1 if nothing remains.
set -eu
src=/run/systemd/resolve/resolv.conf
if [ ! -f "$src" ]; then
  src=/etc/resolv.conf
fi
out=/var/lib/arena/dnsmasq.servers
mkdir -p /var/lib/arena
awk '/^nameserver / && $2 != "127.0.0.53" { print "server="$2 }' "$src" > "$out"
if [ ! -s "$out" ]; then
  echo "server=1.1.1.1" > "$out"
fi
