#!/bin/sh
set -eu
umask 077
set -a
. ./.env
set +a
work=$(mktemp -d)
trap 'if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; fi; rm -f "$work/agent" "$work/cookies"; rmdir "$work"' EXIT
go build -o "$work/agent" ./agent
docker compose up -d --build --wait
url=http://127.0.0.1:8787
curl --retry 10 --retry-connrefused -fsS -c "$work/cookies" -d username=admin --data-urlencode password="$ADMIN_PASSWORD" "$url/login"
export HOST_ID="test-$(date +%s)"
PLUGINS=process "$work/agent" &
pid=$!
for i in $(seq 1 20); do
  if curl -fsS -b "$work/cookies" "$url/assets?id=$HOST_ID" >/dev/null &&
    curl -fsS -b "$work/cookies" "$url/hosts" | python3 -c 'import json,os,sys
sys.exit(not any(h["ID"]==os.environ["HOST_ID"] and h["Online"] for h in json.load(sys.stdin)))'; then
    curl -fsS -b "$work/cookies" -X POST "$url/logout" >/dev/null
    echo "gRPC + MongoDB OK"
    exit 0
  fi
  sleep 2
done
exit 1
