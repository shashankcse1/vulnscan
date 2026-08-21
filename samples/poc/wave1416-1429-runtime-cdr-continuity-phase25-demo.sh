#!/usr/bin/env bash
# Waves 1416–1429 — Runtime/CDR Continuity Phase 25
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1416–1429 Runtime/CDR Continuity Phase 25 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/runtime/wazuh/art21-bridge" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.runtimeWazuhArt21Bridge|{wave,passed,alerts}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/runtime/osquery/job-queue" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.runtimeOsqueryJobQueue|{wave,passed,jobs}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/runtime/mitre/attack-heatmap" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.runtimeMitreAttackHeatmap|{wave,passed,tactics}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/runtime/drift/container-sbom" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.runtimeContainerDriftSbom|{wave,passed,driftCount}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/runtime-cdr/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.runtimeCdrContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["WAZUH","OSQUERY","ATTCK","DRIFT"],"maxGaps":999,"dryRun":true,"maxRuntimeCdrFails":999,"minRuntimeCdrSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
