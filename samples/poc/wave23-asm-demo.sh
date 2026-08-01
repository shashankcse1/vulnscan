#!/usr/bin/env bash
# Wave 23 — ASM long-retention analytics lite smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=(-H "Content-Type: application/json")
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 23 ASM analytics → ${BASE} =="
echo "-- snapshot #1"
curl -sS -X POST "${BASE}/api/v1/cnapp/asm/snapshot" "${HDR[@]}"
echo
echo "-- snapshot #2 (delta)"
curl -sS -X POST "${BASE}/api/v1/cnapp/asm/snapshot" "${HDR[@]}"
echo
echo "-- history (CHANGED ports + multi-batch)"
curl -sS "${BASE}/api/v1/cnapp/asm/history?days=90&limit=20" "${HDR[@]:1}" \
  | jq '{windowDays,appearedCount,disappearedCount,changedCount,batches:(.batches|length)}'
echo "-- timeline"
curl -sS "${BASE}/api/v1/cnapp/asm/timeline?days=90" "${HDR[@]:1}" \
  | jq '{windowDays,batchCount,retentionDays,publicCountByBatch}'
echo "OK — open UI /asm"
