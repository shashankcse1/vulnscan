#!/usr/bin/env bash
# Waves 1332–1345 — DORA ICT Continuity Phase 19
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1332–1345 DORA ICT Continuity Phase 19 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/dora/ict/risk-register" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.doraIctRiskRegister|{wave,passed,assets}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/dora/tpp/concentration-board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.doraTppConcentrationBoard|{wave,passed,concentrationPct}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/dora/incident/major-pack" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.doraMajorIncidentPack|{wave,passed,initialHours}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/dora/tlpt/readiness-scorer" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.doraTlptReadinessScorer|{wave,passed,scorePercent}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/dora-ict/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.doraIctContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["ICTREG","TPP","MAJOR","RESIL"],"maxGaps":999,"dryRun":true,"maxDoraIctFails":999,"minDoraIctSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
