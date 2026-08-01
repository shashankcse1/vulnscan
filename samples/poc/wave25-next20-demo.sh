#!/usr/bin/env bash
# Wave 25 — Next-20 Pack smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 25 Next-20 Pack → ${BASE} =="
curl -sS "${BASE}/api/v1/cnapp/next20/brief" "${HDR[@]}" \
  | jq '{capabilityCount,signalSum,recommendations:(.recommendations|length)}'
for p in \
  /cloud/public-lambda-no-auth \
  /runtime/falco-shell-spawn \
  /appsec/cve-epss-high-open \
  /program/campaigns-unassigned
do
  echo "GET /api/v1/cnapp/next20${p}"
  curl -sS "${BASE}/api/v1/cnapp/next20${p}?limit=5" "${HDR[@]}" | jq '{count,cue}'
done
echo "OK — open UI /next20"
