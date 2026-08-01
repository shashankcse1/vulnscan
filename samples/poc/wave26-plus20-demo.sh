#!/usr/bin/env bash
# Wave 26 — Plus-20 Pack smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 26 Plus-20 Pack → ${BASE} =="
curl -sS "${BASE}/api/v1/cnapp/plus20/brief" "${HDR[@]}" \
  | jq '{capabilityCount,signalSum,recommendations:(.recommendations|length)}'
for p in \
  /cloud/public-message-brokers \
  /runtime/edr-policy-disabled \
  /appsec/secret-rotation-overdue \
  /program/campaigns-overdue
do
  echo "GET /api/v1/cnapp/plus20${p}"
  curl -sS "${BASE}/api/v1/cnapp/plus20${p}?limit=5" "${HDR[@]}" | jq '{count,cue}'
done
echo "OK — open UI /plus20"
