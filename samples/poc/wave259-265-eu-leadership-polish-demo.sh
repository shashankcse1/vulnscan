#!/usr/bin/env bash
# Waves 259–265 — EU leadership polish (live close · dedupe · counsel · gate export · path echo · digest cue)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 259–265 EU leadership polish @ ${BASE} =="

echo "-- 260/263 week-ops close (dry-run + path echo) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/week-ops-close" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"role":"mssp"}' \
  | jq '(.euPath//.)|{wave,dryRun,role,pass,path:{role,nextAction},share:{wave,pass}}'

echo "-- 261 proof counsel/--local cues --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,counselPackHref,offlineVerifyCue,qesReturn:{available},airGapReceipt:{available}}'

echo "-- 262 gate failures shape --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=manufacturer" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,pass,failureCount,failures}'

echo "-- 264 digest close cue --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '(.euPath//.)|{wave,narrative:(.narrative|.[0:180]),openCounts:{isolationDrillOpen,acceptanceOpen,evaluatorShareOpen}}'

echo "-- 265 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]? | select(.code|test("WEEK_OPS|GATE_ACCEPTANCE|PROOF_QES|ENISA|EIDAS"))] | map(.code)' 2>/dev/null || true

echo "== Wave 259–265 polish demo done =="
