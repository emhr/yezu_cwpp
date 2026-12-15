#!/bin/sh
set -eu
set -a
. ./.env
set +a
docker compose up -d --build --wait
for n in $(seq 1 20); do
  if curl -fsS -u "admin:$ADMIN_PASSWORD" http://127.0.0.1:8787/hosts >/dev/null; then break; fi
  sleep 1
done
id="smoke-$(date +%s)"
for i in 1 2; do
  curl -fsS -H "Authorization: Bearer $AGENT_TOKEN" -d "{\"ID\":\"$id\",\"Name\":\"demo\",\"CPU\":91}" http://127.0.0.1:8787/heartbeat
done
curl -fsS -u "admin:$ADMIN_PASSWORD" http://127.0.0.1:8787/hosts |
python3 -c 'import json,sys
rows=[h for h in json.load(sys.stdin) if h["ID"]==sys.argv[1]]
assert len(rows)==1 and rows[0]["Online"] and rows[0]["Alerts"]==["CPU"]
print("MongoDB heartbeat OK")' "$id"
