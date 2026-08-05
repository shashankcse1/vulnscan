#!/usr/bin/env bash
# Waves 238–244 — EU leadership polish (share history · gate freshness · week-ops · kits)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 238–244 EU leadership polish @ ${BASE} =="

echo "-- 238 share history detail --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/evaluator-share" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' >/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/proof/evaluator-shares?limit=3" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,count,items:[.items[0]?|{pass,acceptancePass,qesHashMatch,airGapReceiptAvailable,counselOk}]}'

echo "-- 239 gate acceptance freshness --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=manufacturer" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,pass,thresholds:{requireAcceptanceFresh,maxAcceptanceAgeHours,requireAirGapReceipt},live:{acceptancePass,acceptanceAgeHours,acceptanceOpen,airGapReceiptAvailable}}'

echo "-- 240 week-ops QES + share --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '(.euPath//.)|{wave,openCounts:{acceptanceOpen,qesReturnOpen,evaluatorShareOpen,isolationDrillOpen,totalOpen}}'

echo "-- 232/242 proof acceptance board --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{acceptancePass,acceptanceAgeHours,acceptanceOpen,wave}'

echo "-- 237/244 honest gaps (EU + gate freshness) --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]? | select(.code|test("ENISA|EIDAS|MSSP_SAAS|OFFLINE|NOTIFIED|GATE_ACCEPTANCE"))] | map(.code)' 2>/dev/null || true

echo "== Wave 238–244 polish demo done =="
