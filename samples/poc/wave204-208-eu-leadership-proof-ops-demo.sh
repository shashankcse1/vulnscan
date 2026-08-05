#!/usr/bin/env bash
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
ROLE="${PROOF_ROLE:-manufacturer}"

echo "== Wave 204–208 leadership proof ops @ ${BASE} (role=${ROLE}) =="

echo "-- live proof --"
curl -sS "${BASE}/api/v1/compliance/eu/proof" "${HDR[@]}" \
  | jq '(.euProof//.)|{compositeScorePercent,grade,pathCompletionPercent,airGapFreshnessStatus,msspIsolationPass,gapCount}'

echo "-- snapshot --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/snapshot" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"roleCue\":\"${ROLE}\"}" \
  | jq '(.euProof//.)|{wave,snapshot:(.snapshot|{id,grade,compositeScorePercent,roleCue})}'

echo "-- threshold gate --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/gate?role=${ROLE}" "${HDR[@]}" \
  | jq '(.euProof//.)|{wave,role,pass,failureCount,failures,thresholds}'

echo "-- evaluate grade-drop alerts (forceSeed) --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/alerts/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"dryRun\":false,\"forceSeed\":true,\"role\":\"${ROLE}\"}" \
  | jq '(.euProof//.)|{wave,evaluated,alertsCreated,planned,gatePass}'

echo "-- alerts summary --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/alerts/summary" "${HDR[@]}" \
  | jq '(.euProof//.)|{total,open,gradeDrop,scoreDrop,thresholdFail}'

echo "-- digest dry-run --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/alerts/digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '(.euProof//.)|{wave,openCount,digest:(.digest|{kind,subject})}'

echo "-- capsule sync --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/capsules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSnapshot":true}' \
  | jq '(.euProof//.)|{wave,mode,sealed}'

echo "-- ops summary --"
curl -sS "${BASE}/api/v1/compliance/eu/proof/summary" "${HDR[@]}" \
  | jq '(.euProof//.)|{opsWave,grade,compositeScorePercent,snapshotCount,openProofAlerts,capsuleLinked,gapCount}'
