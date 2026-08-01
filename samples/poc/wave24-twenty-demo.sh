#!/usr/bin/env bash
# Wave 24 — Twenty Pack + ticket sync lite smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=(-H "Content-Type: application/json")
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 24 Twenty Pack → ${BASE} =="
curl -sS "${BASE}/api/v1/cnapp/twenty/brief" "${HDR[@]:1}" \
  | jq '{capabilityCount,signalSum,recommendations:(.recommendations|length)}'
echo "-- sample cloud/runtime/appsec/program"
for p in \
  /cloud/public-db-no-private-link \
  /runtime/edr-agents-offline-critical \
  /appsec/malicious-package-backlog \
  /program/campaigns-without-ticket
do
  echo "GET /api/v1/cnapp/twenty${p}"
  curl -sS "${BASE}/api/v1/cnapp/twenty${p}?limit=5" "${HDR[@]:1}" | jq '{count,cue}'
done
echo "-- outbound comment (local)"
curl -sS -X POST "${BASE}/api/v1/integrations/tickets/VS-DEMO01/comment" "${HDR[@]}" \
  -d '{"body":"Wave 24 demo comment","provider":"local"}' | jq .
echo "OK — open UI /twenty"
