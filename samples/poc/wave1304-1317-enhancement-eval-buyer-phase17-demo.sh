#!/usr/bin/env bash
# Waves 1304–1317 — Enhancement EVAL_BUYER / GA Phase 17
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1304–1317 Enhancement EVAL_BUYER Phase 17 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/enhancements/eval/competitive-matrix" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementEvalCompetitiveMatrix|{wave,passed,rowCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/eval/buyer-diligence" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementEvalBuyerDiligence|{wave,passed,roomCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/eval/roi-calculator" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementEvalRoiCalculator|{wave,passed,estimatedCostAvoided}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/eval/poc-checklist" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementEvalPocChecklist|{wave,passed,stepCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/enhancements/ga/readiness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementGaReadiness|{wave,passed,enhancedCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/enhancements/eval-buyer/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.enhancementEvalBuyerBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["EVAL","BUYER"],"maxGaps":999,"dryRun":true,"maxEvalFails":999,"minEvalSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
