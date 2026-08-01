#!/usr/bin/env bash
# Wave 22 — Non-Java IAST contract smoke (Node / .NET / Python sample POSTs)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=(-H "Content-Type: application/json")
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 22 IAST contract → ${BASE} =="
for f in events-node.json events-dotnet.json events-python.json; do
  echo "-- ingest $f"
  curl -sS -X POST "${BASE}/api/v1/iast/events" "${HDR[@]}" \
    -d "$(jq -c '.events' "${ROOT}/samples/iast/${f}")"
  echo
done
echo "-- recent events (top lines)"
curl -sS "${BASE}/api/v1/iast/events" "${HDR[@]:1}" | jq '.[0:5] | map({language,eventType,appName,title})' || true
echo "OK"
