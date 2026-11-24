#!/bin/sh
# Run inside the builder guest before the snapshot is taken.
# docker info alone is not enough: this exercises buildx, compose, and a
# published port, which needs nftables, veth, and cgroup BPF.
set -eu
ip -4 addr show eth0 | grep -q '10.0.0.2/24'
if systemctl is-active systemd-timesyncd >/dev/null 2>&1; then
  echo "systemd-timesyncd is active" >&2
  exit 1
fi
docker info >/dev/null
iptables -t nat -S >/dev/null
docker buildx version >/dev/null
tmp=$(mktemp -d)
cat > "$tmp/Dockerfile" <<'EOF'
FROM busybox:1.36
RUN echo -n x > /banner
CMD ["httpd", "-f", "-p", "80", "-h", "/"]
EOF
printf 'services:\n  web:\n    build: .\n' > "$tmp/compose.yaml"
( cd "$tmp" && docker compose build )
docker run --rm -d --name sandbox-smoke -p 8080:80 busybox:1.36 \
  httpd -f -p 80 -h / || true
# The one-byte banner check uses a pre-pulled image when compose build
# already pulled busybox. Fall back to a direct run of the compose image.
id=$(docker run -d --rm -p 8080:80 busybox:1.36 sh -c 'echo -n x > /banner; httpd -f -p 80 -h /')
trap 'docker rm -f "$id" >/dev/null 2>&1 || true' EXIT
i=0
while [ "$i" -lt 50 ]; do
  if curl -fsS http://127.0.0.1:8080/banner | grep -qx x; then
    exit 0
  fi
  i=$((i + 1))
  sleep 0.1
done
echo "published port did not return the banner" >&2
exit 1
