#!/usr/bin/env bash
# Wave 147 — CRA support-period expiry watch lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 147 CRA support-period watches → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/cra/support-watches/readiness" "${HDR[@]}" \
  | jq '(.supportWatch//.)|{activeProducts,withSupportPeriodEnd,soonOrExpiredProducts,warnThresholdDays,openWatches,cue}' 2>/dev/null || true

echo "-- Sync lab watches (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/support-watches/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.supportWatch//.)|{mode,seeded,cue}' 2>/dev/null || true

echo "-- Evaluate (forceSeed — patch near/expired support dates + scan ACTIVE products)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/support-watches/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.supportWatch//.)|{watchesCreated,productsScanned,productsEvaluated,items:(.items//[])|map({productRemoteId,severity,daysRemaining,watchStatus,detail})}' 2>/dev/null || true

echo "-- Summary + list open"
curl -sS "${BASE}/api/v1/compliance/cra/support-watches/summary" "${HDR[@]}" \
  | jq '(.supportWatch//.)|{total,open,critical,warn,info,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/cra/support-watches?status=OPEN&limit=5" "${HDR[@]}" \
  | jq '(.supportWatch//.)|{count,items:(.items//[])|map({productRemoteId,severity,daysRemaining,watchStatus})}' 2>/dev/null || true

echo "-- Digest dry-run (default)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/support-watches/digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '(.supportWatch//.)|{dryRun,openCount,digest:(.digest//{}|{subject,openCount}),notify:(.notify//{}|{dryRun,available,wouldFanOut})}' 2>/dev/null || true

echo "OK — Wave 147 CRA support-period expiry watch lite (not full lifecycle PLM SaaS / not manufacturer ERP)"
echo "UI: Settings → Evaluate support watches / Support watch digest"
