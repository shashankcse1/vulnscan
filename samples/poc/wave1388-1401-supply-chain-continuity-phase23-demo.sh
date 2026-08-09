#!/usr/bin/env bash
# Waves 1388–1401 — Supply-Chain Continuity Phase 23
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1388–1401 Supply-Chain Continuity Phase 23 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/supply/guac/collector-adapter" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.supplyGuacCollectorAdapter|{wave,passed,optional}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/supply/blast-radius/query" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.supplyBlastRadiusQuery|{wave,passed,packageName,shipsCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/supply/allstar/posture-sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.supplyAllStarPostureSync|{wave,passed,branchProtection}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/supply/zizmor/actions-bridge" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.supplyZizmorActionsBridge|{wave,passed,workflows}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/supply-chain/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.supplyChainContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["GUAC","BLAST","ALLSTAR","ZIZMOR"],"maxGaps":999,"dryRun":true,"maxSupplyFails":999,"minSupplySensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
