#!/usr/bin/env bash
# Waves 1318–1331 — NIS2 Entity Continuity Phase 18
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1318–1331 NIS2 Entity Continuity Phase 18 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/nis2/entity/classifier-wizard" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.nis2EntityClassifierWizard|{wave,passed,entityClass}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art23/sla-heatmaps" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.nis2Art23SlaHeatmaps|{wave,passed,checkCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/nis2/csirt/directory-import" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.nis2CsirtDirectoryImport|{wave,passed,imported}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/nis2/entity/cross-border-rollup" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.nis2CrossBorderEntityRollup|{wave,passed,entities,countries}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/nis2-entity/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.nis2EntityContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["CLASSIF","ART23","CSIRT","XBORDER"],"maxGaps":999,"dryRun":true,"maxNis2EntityFails":999,"minNis2EntitySensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
