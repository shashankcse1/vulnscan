#!/usr/bin/env bash
# MSSP reference — advance EU golden path + portal book cues + gate acceptance
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
ROLE="${PROOF_ROLE:-mssp}"
echo "== MSSP golden path @ ${BASE} (role=${ROLE}) =="

echo "-- article sync (Wave 209 hashes) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/articles/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceSeed":true}' \
  | jq -c '(.euArticles//.)|{articlesSeeded,bindingsEvaluated}' 2>/dev/null || true

echo "-- air-gap trust pin + transfer receipt (Wave 210) --"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/trust-roots/pin-session" "${HDR[@]}" \
  | jq -c '{keyId,registered,manifestHash}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/transfer-receipts" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceExport":true}' \
  | jq -c '{recorded,manifestHash,warehouseId}' 2>/dev/null || true

echo "-- MSSP EU scorecard sync (portal customers for requirePortalCustomers) --"
curl -sS -X POST "${BASE}/api/v1/mssp/eu-scorecards/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceSeed":true}' \
  | jq -c '(.msspEuScorecard//.//euScorecards//.)|{upserted,customers,count}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/mssp/portal/summary" "${HDR[@]}" \
  | jq -c '(.msspPortal//.)|{customers,customersWithScorecard}' 2>/dev/null || true

echo "-- advance 8 golden-path steps (Wave 211; MSSP min path 83%) --"
for i in 1 2 3 4 5 6 7 8; do
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/advance" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":false}' \
    | jq -c '(.euPath//.)|{step,stepStatus,completedSteps}' 2>/dev/null || true
done

echo "-- MSSP isolation drill (Wave 212) --"
curl -sS -X POST "${BASE}/api/v1/mssp/portal/isolation-drill" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '(.msspPortal//.)|{pass,checksPassed,checksTotal}' 2>/dev/null || true

echo "-- reference acceptance (Wave 213) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/reference-acceptance" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"role\":\"${ROLE}\",\"runIsolationDrill\":false}" \
  | jq '(.euProof//.)|{pass,gatePass,pathCompletionPercent,bindingsHashed,airGapFreshnessStatus,msspIsolationPass,failures}'

echo "-- threshold gate (Wave 239 freshness) --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=${ROLE}" "${HDR[@]}" \
  | jq '(.euProof//.)|{role,pass,failureCount,failures,thresholds,live}' 2>/dev/null || true

echo "-- evaluator share (Wave 220/236) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/evaluator-share" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"role\":\"${ROLE}\",\"runIsolationDrill\":false}" \
  | jq '(.euProof//.)|{pass,acceptancePass,wave,qesReturn,airGapReceipt}'

echo "-- role nextAction + share history + scoped identity (Wave 228/238/224) --"
curl -sS "${BASE}/api/v1/compliance/eu/path/status?role=${ROLE}" "${HDR[@]}" \
  | jq -c '(.euPath//.)|{role,nextAction,completedSteps}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/proof/evaluator-shares?limit=3" "${HDR[@]}" \
  | jq -c '(.euProof//.)|{count,wave,items:[.items[0]?|{pass,ageHours,shareOpen,qesHashMatch,airGapReceiptAvailable}]}' 2>/dev/null || true
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [[ -x "${SCRIPT_DIR}/scoped-identity.sh" ]]; then
  (cd "${SCRIPT_DIR}" && ./scoped-identity.sh) || true
fi

echo "-- week-ops close (Wave 266/273) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/week-ops-close" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d "{\"dryRun\":true,\"role\":\"${ROLE}\"}" \
  | jq -c '(.euPath//.)|{wave,shareWave,skipAcceptance,pass,path:{role,nextAction}}' 2>/dev/null || true

echo "-- week-ops digest (Wave 274) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq -c '(.euPath//.)|{wave,weekOpsCloseHint,openCounts:{acceptanceOpen,qesReturnOpen,evaluatorShareOpen,totalOpen}}' 2>/dev/null || true

echo "-- proof board --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{compositeScorePercent,grade,pathCompletionPercent,articleCoveragePercent,bindingsHashed,airGapFreshnessStatus,msspIsolationPass,msspIsolationDrillAgeHours,acceptancePass,acceptanceAgeHours,acceptanceOpen,lastCloseShare:{available,skipAcceptance,ageHours}}'
