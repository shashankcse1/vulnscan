#!/usr/bin/env bash
# Wave 164 — unified EU auditor sneakernet bundle
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 164 EU auditor bundle → ${BASE} =="

echo "-- Generate bundle"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/bundles/generate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '(.euBundle//.)|{id,remoteId,status,payloadTruncated,wave,cue}' 2>/dev/null || true

echo "-- Sync lab bundle (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/bundles/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euBundle//.)|{bundlesCreated,forceSeed,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/bundles/summary" "${HDR[@]}" \
  | jq '(.euBundle//.)|{total,ready,exported,wave,cue}' 2>/dev/null || true

echo "OK — Wave 164 EU auditor bundle (not GRC export SaaS / not eDelivery / not Stella Ops clone)"
