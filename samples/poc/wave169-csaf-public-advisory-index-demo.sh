#!/usr/bin/env bash
# Wave 169 — CSAF public advisory index deepen lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 169 CSAF public advisory index → ${BASE} =="

echo "-- Admin sync (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/csaf/public-index/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.csafPublicIndex//.)|{published,upserted,advisoriesEnsured,wave,cue}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/csaf/public-index/summary" "${HDR[@]}" \
  | jq '(.csafPublicIndex//.)|{total,published,draft,wave,cue}' 2>/dev/null || true

echo "-- Anonymous public list"
curl -sS "${BASE}/api/v1/public/cra/advisories" \
  | jq '(.publicAdvisory//.)|{count,items:[.items[0]?],wave,cue}' 2>/dev/null || true

echo "OK — Wave 169 CSAF public advisory index (not ENISA EVD / not full CSAF provider network)"
