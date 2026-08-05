#!/usr/bin/env bash
# Waves 245–251 — EU leadership polish (share unify · proof QES · gate UI · share age · week-ops ages)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 245–251 EU leadership polish @ ${BASE} =="

echo "-- 245/248 share wave unify + age --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/evaluator-share" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' \
  | jq '(.euProof//.)|{wave,pass,qesReturn:{available,status},airGapReceipt:{available}}'
curl -sS "${BASE}/api/v1/compliance/eu/proof/evaluator-shares?limit=2" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,items:[.items[0]?|{ageHours,shareOpen,airGapReceiptAvailable}]}'

echo "-- 246 proof QES/receipt board --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,acceptanceOpen,acceptanceAgeHours,qesReturn:{available,status,hashMatch},airGapReceipt:{available,manifestHash}}'

echo "-- 239/247 gate live freshness --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=manufacturer" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,pass,thresholds:{requireAcceptanceFresh,requireAirGapReceipt},live:{acceptancePass,acceptanceAgeHours,acceptanceOpen,airGapReceiptAvailable}}'

echo "-- 249 week-ops ages --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '(.euPath//.)|{wave,openCounts:{isolationDrillAgeHours,acceptanceAgeHours,evaluatorShareAgeHours,qesReturnOpen,totalOpen}}'

echo "-- 250 manufacturer counsel/QES nextAction --"
curl -sS "${BASE}/api/v1/compliance/eu/path/status?role=manufacturer" "${HDR[@]}" \
  | jq -c '(.euPath//.)|{role,completedSteps,nextAction}' 2>/dev/null || true

echo "-- 251 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]? | select(.code|test("ENISA|EIDAS|GATE_ACCEPTANCE|PROOF_QES|OFFLINE|NOTIFIED"))] | map(.code)' 2>/dev/null || true

echo "== Wave 245–251 polish demo done =="
