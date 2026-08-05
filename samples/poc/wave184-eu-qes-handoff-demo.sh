#!/usr/bin/env bash
# Wave 184 — external QES handoff pack lite (not eIDAS QES / not TSP product)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 184 EU QES handoff → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/qes-handoff/readiness" "${HDR[@]}" \
  | jq '(.euQesHandoff//.)|{scorePercent,capsuleAvailable,docAvailable,articleTraceAvailable,wave,cue}' 2>/dev/null || true

echo "-- Prepare"
PREP=$(curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/prepare" \
  "${HDR[@]}" -H "Content-Type: application/json" -d '{"dryRun":false}')
echo "$PREP" | jq '(.euQesHandoff//.)|{id,docCue,capsuleHash,checklist,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/qes-handoff/summary" "${HDR[@]}" \
  | jq '(.euQesHandoff//.)|{packs,ready,sent,returned,wave}' 2>/dev/null || true

PACK_ID=$(echo "$PREP" | jq -r '(.euQesHandoff//.).id//empty' 2>/dev/null || true)
if [[ -n "$PACK_ID" && "$PACK_ID" != "null" ]]; then
  echo "-- Export pack ${PACK_ID}"
  curl -sS "${BASE}/api/v1/compliance/eu/qes-handoff/${PACK_ID}/export" "${HDR[@]}" \
    | jq '(.euQesHandoff//.).export|{format}' 2>/dev/null || true
fi

echo "OK — Wave 184 EU QES handoff (not eIDAS QES / not TSP product)"
