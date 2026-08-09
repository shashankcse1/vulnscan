#!/usr/bin/env bash
# Waves 1346–1359 — Sovereign Continuity Phase 20
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1346–1359 Sovereign Continuity Phase 20 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/sovereign/residency/policy-dsl" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignResidencyPolicyDsl|{wave,passed,region}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/sovereign/tia/wizard" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignTransferImpactWizard|{wave,passed,destination}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/sovereign/airgap/usb-manifest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignAirGapUsbManifest|{wave,passed,packages}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/sovereign/offline/cve-freshness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignOfflineCveFreshness|{wave,passed,ageHours}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/sovereign/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["LOCALITY","SCHREMS","EGRESS","OFFFEED"],"maxGaps":999,"dryRun":true,"maxSovereignFails":999,"minSovereignSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
