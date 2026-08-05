#!/usr/bin/env bash
# Wave 161 — CRA product risk-class / CE marking cue catalog
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 161 CRA risk-class catalog → ${BASE} =="

echo "-- Admin sync (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/risk-classes/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.craRiskClass//.)|{upserted,classified,productsEnsured,wave,cue}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/risk-classes/summary" "${HDR[@]}" \
  | jq '(.craRiskClass//.)|{total,active,critical,important,ceMarked,wave,cue}' 2>/dev/null || true

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/cra/risk-classes/readiness" "${HDR[@]}" \
  | jq '(.craRiskClass//.)|{scorePercent,classifiedActive,gapCount,wave,cue}' 2>/dev/null || true

echo "OK — Wave 161 CRA risk-class catalog (not notified-body classification SaaS / not full CRA risk-engine)"
