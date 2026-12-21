#!/usr/bin/env bash
# Clear stale UDP connection-tracking entries for a service whose UDP ports Docker publishes (flows, traps).
#   scripts/fix-udp-conntrack.sh flows 6343 2055 4739
#   scripts/fix-udp-conntrack.sh traps 162
# Why: when the container is replaced, a sender with a fixed source port (sFlow / NetFlow agents, trap senders) that
# keeps sending can keep a connection-tracking entry that points at the old container, or at nothing while the port
# was unmapped. Its packets are then dropped for as long as it keeps sending. An entry whose reply does not come from
# the service's current container is stale; deleting a UDP entry is harmless: the next packet creates a correct one.
# scripts/release.sh runs this after replacing such a service. Same method as scripts/fix-syslog-conntrack.sh (port 514).
set -euo pipefail
cd "$(dirname "$0")/.."
svc="${1:?service}"; shift
[ "$#" -gt 0 ] || { echo "usage: $0 <service> <published udp port>..." >&2; exit 2; }
cid="$(docker compose ps -q "$svc" | head -1)"
[ -n "$cid" ] || { echo "$svc is not running" >&2; exit 1; }
ips="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$cid")"
# the ingress image carries conntrack-tools (deploy/ingress/Dockerfile)
docker run --rm --net=host --cap-drop=ALL --cap-add=NET_ADMIN --user root --entrypoint /bin/sh fortisiem-ingress:1.0.0 -c '
  ips="$1"; shift
  for port in "$@"; do
    conntrack -L -p udp --orig-port-dst "$port" 2>/dev/null | while read -r line; do
      ok=""
      for ip in $ips; do case "$line" in *"src=$ip "*) ok=1;; esac; done   # reply from the current container
      [ -n "$ok" ] && continue
      set -- $(echo "$line" | awk "{for (i = 1; i <= NF; i++) { if (\$i ~ /^src=/ && s == \"\") s = substr(\$i, 5); if (\$i ~ /^sport=/ && p == \"\") p = substr(\$i, 7) } print s, p}")
      [ -n "${1:-}" ] && conntrack -D -p udp --orig-src "$1" --orig-port-src "$2" --orig-port-dst "$port" >/dev/null 2>&1 \
        && echo "cleared stale entry for $1:$2 → udp/$port"
    done
  done
  exit 0' sh "$ips" "$@"
