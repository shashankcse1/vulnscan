#!/usr/bin/env bash
# Waves 420–433 — EU productization Phase 6
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 420–433 EU productization Phase 6 @ ${BASE} =="

echo "-- 420 completeness --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence/completeness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.euEvidenceCompleteness|{wave,grade,overallPercent}' 2>/dev/null || true

echo "-- 421 wizard --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence/wizard" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"role":"manufacturer"}' \
  | jq '.euEvidenceWizard|{wave,role,stepCount}' 2>/dev/null || true

echo "-- 422 Art.11 binder --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/art11/binder" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.craArt11Binder|{wave,count}' 2>/dev/null || true

echo "-- 423 TLPT campaigns --"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/tlpt/campaigns/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.doraTlptCampaigns|{wave,count,gapCount}' 2>/dev/null || true

echo "-- 424 CSIRT templates --"
curl -sS "${BASE}/api/v1/compliance/nis2/csirt/templates" "${HDR[@]}" \
  | jq '{wave,count}' 2>/dev/null || true

echo "-- 425 auditor replay --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/auditor-pack/replay" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.euAuditorReplayPack|{wave,artifactCount}' 2>/dev/null || true

echo "-- 426 counsel i18n --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/counsel-pack/i18n/completeness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.euCounselI18n|{wave,coveragePercent,passed}' 2>/dev/null || true

echo "-- 427 MSSP white-label PDF --"
curl -sS -X POST "${BASE}/api/v1/compliance/mssp/white-label/pdf/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"brandName":"Lab MSSP"}' \
  | jq '.msspWhiteLabelPdf|{wave,pageCount}' 2>/dev/null || true

echo "-- 428 eDelivery sim --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/authority/edelivery/simulate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"memberState":"DE"}' \
  | jq '.euAuthorityEdelivery|{wave,passed,memberState}' 2>/dev/null || true

echo "-- 429 portal board --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/portal/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.craPortalBoard|{wave,linkCount,passed}' 2>/dev/null || true

echo "-- 430 multi-entity rollup --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/entities/rollup" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.euMultiEntityRollup|{wave,entityCount,gapCount}' 2>/dev/null || true

echo "-- 431 productization board + 432 gate --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/productization/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.euProductizationBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["DOC","PORTAL","AUTHORITY","TLPT"],"maxGaps":999,"dryRun":true,"maxProductizationFails":999,"minProductizationSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("EU_EVIDENCE_") or startswith("CRA_ART11") or startswith("DORA_TLPT") or startswith("NIS2_CSIRT") or startswith("EU_AUDITOR") or startswith("EU_COUNSEL_I18N") or startswith("MSSP_WHITELABEL") or startswith("EU_AUTHORITY") or startswith("CRA_MANUFACTURER") or startswith("EU_MULTI_ENTITY") or startswith("EU_PRODUCTIZATION") or startswith("EU_GATE_DOC")))' 2>/dev/null || true

echo "== done =="
