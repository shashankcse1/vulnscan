#!/usr/bin/env bash
# Waves 273–279 — EU leadership polish (path-complete close · digest hint · lastCloseShare · kit cues)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 273–279 EU leadership polish @ ${BASE} =="

echo "-- 273 path-complete nextAction (best-effort if path already advanced) --"
curl -sS "${BASE}/api/v1/compliance/eu/path/status?role=manufacturer" "${HDR[@]}" \
  | jq '(.euPath//.)|{completedSteps,nextAction}'

echo "-- 274 weekly digest weekOpsCloseHint --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '(.euPath//.)|{wave,weekOpsCloseHint,narrative:(.narrative|.[0:160])}'

echo "-- 266/276 live close → lastCloseShare --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/week-ops-close" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer"}' \
  | jq '(.euPath//.)|{wave,shareWave,skipAcceptance,pass}'
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,lastCloseShare,counselPackHref,offlineVerifyCue}'

echo "-- 270 continuous digest hint --"
curl -sS -X POST "${BASE}/api/v1/digests/run-scheduled?kind=weekly" "${HDR[@]}" \
  | jq '{euWeekOps:(.euWeekOps//{weekOpsCloseHint,wave,totalOpen})}'

echo "-- 279 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]? | select(.code|test("WEEK_OPS|PATH_COMPLETE|GATE_ACCEPTANCE|PROOF_QES|ENISA|EIDAS"))] | map(.code)' 2>/dev/null || true

echo "== Wave 273–279 polish demo done =="
