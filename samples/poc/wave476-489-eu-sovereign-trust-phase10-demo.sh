#!/usr/bin/env bash
# Waves 476–489 — EU Sovereign Trust Phase 10
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 476–489 EU Sovereign Trust Phase 10 @ ${BASE} =="

echo "-- 476 residency --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/residency/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.dataResidency|{wave,passed,failedCount}' 2>/dev/null || true

echo "-- 477 transfer-impact --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/transfer-impact/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.transferImpact|{wave,passed}' 2>/dev/null || true

echo "-- 478 soft-boundary --"
curl -sS -X POST "${BASE}/api/v1/ops/tenant-boundary/attest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.tenantBoundary|{wave,passed}' 2>/dev/null || true

echo "-- 479 backup custody --"
curl -sS -X POST "${BASE}/api/v1/ops/tenant-backup/custody" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.tenantBackupCustody|{wave,passed}' 2>/dev/null || true

echo "-- 480 webhook SLO --"
curl -sS -X POST "${BASE}/api/v1/ops/webhooks/delivery-slo/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.webhookDeliverySlo|{wave,passed}' 2>/dev/null || true

echo "-- 481 parser coverage --"
curl -sS -X POST "${BASE}/api/v1/ops/imports/parser-coverage" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.importParserCoverage|{wave,passed,parserCount}' 2>/dev/null || true

echo "-- 482 ASPM correlation --"
curl -sS -X POST "${BASE}/api/v1/ops/aspm/correlation/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.aspmCorrelation|{wave,passed}' 2>/dev/null || true

echo "-- 483 portal freshness --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/portal/artifact-freshness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.craPortalArtifactFreshness|{wave,passed}' 2>/dev/null || true

echo "-- 484 entity residency --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/entities/residency-rollup" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.entityResidencyRollup|{wave,passed}' 2>/dev/null || true

echo "-- 485 RFP pack --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evaluator/rfp-pack" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.evaluatorRfpPack|{wave,passed,answerCount}' 2>/dev/null || true

echo "-- 486 scorecard bridge --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sovereign/scorecard-bridge" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignScorecardBridge|{wave,passed,score}' 2>/dev/null || true

echo "-- 487 board + 488 gate --"
curl -sS -X POST "${BASE}/api/v1/ops/sovereign-trust/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignTrustBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["RESIDENCY","BOUNDARY","WEBHOOK","ASPM"],"maxGaps":999,"dryRun":true,"maxSovereignFails":999,"minSovereignSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("DATA_RESIDENCY") or startswith("TRANSFER_IMPACT") or startswith("TENANT_SOFT") or startswith("TENANT_BACKUP") or startswith("WEBHOOK_DELIVERY") or startswith("IMPORT_PARSER") or startswith("ASPM_CORRELATION") or startswith("CRA_PORTAL") or startswith("EU_ENTITY_RESIDENCY") or startswith("EU_EVALUATOR") or startswith("EU_SOVEREIGN") or startswith("SOVEREIGN_TRUST") or startswith("EU_GATE_RESIDENCY")))' 2>/dev/null || true

echo "== done =="
