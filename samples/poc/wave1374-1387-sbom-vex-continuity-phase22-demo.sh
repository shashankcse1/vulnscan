#!/usr/bin/env bash
# Waves 1374–1387 — SBOM/VEX Continuity Phase 22
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1374–1387 SBOM/VEX Continuity Phase 22 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/sbom/inventory/graph" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sbomBomInventoryGraph|{wave,passed,nodes}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/sbom/vdr/cyclonedx-author" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sbomCyclonedxVdrAuthoring|{wave,passed,format}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/sbom/vex/csaf-roundtrip" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sbomCsafVexRoundTrip|{wave,passed,roundTrip}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/sbom/vex/openvex-preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sbomOpenVexAuthorPreview|{wave,passed,status}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/sbom-vex/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sbomVexContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["BOMINV","VDR","CSAF","CELIC"],"maxGaps":999,"dryRun":true,"maxSbomVexFails":999,"minSbomVexSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
