#!/usr/bin/env bash
# Wave 157 — CRA support-watch digest deepen (Wave 34 schedule cue + continuous EU hook)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 157 CRA support-watch digest deepen → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/cra/support-watches/digest-deepen/readiness" "${HDR[@]}" \
  | jq '(.supportWatchDigest//.)|{openWatches,notificationChannelsAvailable,scheduleEvent,wave,cue}' 2>/dev/null || true

echo "-- Evaluate + digest (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/support-watches/digest-deepen" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false,"scheduleKind":"manual"}' \
  | jq '(.supportWatchDigest//.)|{evaluate,digest:{openCount,scheduleEvent,sent},wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/cra/support-watches/digest-deepen/summary" "${HDR[@]}" \
  | jq '(.supportWatchDigest//.)|{digestRuns,totalDigestSent,scheduleEvent,wave,cue}' 2>/dev/null || true

echo "OK — Wave 157 support-watch digest deepen (not full PLM SaaS / not manufacturer ERP)"
