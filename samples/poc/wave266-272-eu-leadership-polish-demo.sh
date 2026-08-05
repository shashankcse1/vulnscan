#!/usr/bin/env bash
# Waves 266–272 — EU leadership polish (live close · skipAcceptance · digest hint · kit cues)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 266–272 EU leadership polish @ ${BASE} =="

echo "-- 266 week-ops close envelope (dry-run) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/week-ops-close" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"manufacturer"}' \
  | jq '(.euPath//.)|{wave,shareWave,skipAcceptance,dryRun,pass,path:{role,nextAction},share:{wave,skipAcceptance,pass}}'

echo "-- 266/267 live close + share history skipAcceptance --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/week-ops-close" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer"}' \
  | jq '(.euPath//.)|{wave,shareWave,skipAcceptance,pass}'
curl -sS "${BASE}/api/v1/compliance/eu/proof/evaluator-shares?limit=3" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,count,items:[.items[0]?|{pass,skipAcceptance,ageHours,shareOpen}]}'

echo "-- 270 continuous digest weekOpsCloseHint --"
curl -sS -X POST "${BASE}/api/v1/digests/run-scheduled?kind=weekly" "${HDR[@]}" \
  | jq '{euWeekOps:(.euWeekOps//{weekOpsCloseHint,wave,totalOpen})}'

echo "-- 261/269 proof board cues --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,counselPackHref,offlineVerifyCue,acceptanceOpen,acceptanceAgeHours}'

echo "-- 265 honest gaps (still present) --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]? | select(.code|test("WEEK_OPS|GATE_ACCEPTANCE|PROOF_QES|ENISA|EIDAS"))] | map(.code)' 2>/dev/null || true

echo "== Wave 266–272 polish demo done =="
