#!/usr/bin/env bash
# Waves 490–503 — EU Continuous Assurance Phase 11
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 490–503 EU Continuous Assurance Phase 11 @ ${BASE} =="

echo "-- 490 pulse --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/continuous/assurance-pulse" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.continuousAssurancePulse|{wave,passed,failedCount}' 2>/dev/null || true

echo "-- 491 SLA board --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla/assurance-board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.euSlaAssuranceBoard|{wave,passed}' 2>/dev/null || true

echo "-- 492 counsel handoff --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/counsel/handoff-pack" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.counselHandoffPack|{wave,passed}' 2>/dev/null || true

echo "-- 493 QES handoff --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes/handoff-deepen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.qesHandoffDeepen|{wave,passed}' 2>/dev/null || true

echo "-- 494 authority handoff --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/authority/handoff-pack" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.authorityHandoffPack|{wave,passed}' 2>/dev/null || true

echo "-- 495 auditor enrich --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/auditor/handoff-enrich" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.auditorHandoffEnrich|{wave,passed}' 2>/dev/null || true

echo "-- 496 trends --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/trends/assurance" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.readinessTrendAssurance|{wave,passed}' 2>/dev/null || true

echo "-- 497 portal continuous --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/portal/continuous-cue" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.manufacturerContinuousPortal|{wave,passed}' 2>/dev/null || true

echo "-- 498 article counsel --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/articles/counsel-bridge" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.articleCounselBridge|{wave,passed}' 2>/dev/null || true

echo "-- 499 golden-path --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/golden-path/assurance" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.goldenPathAssurance|{wave,passed}' 2>/dev/null || true

echo "-- 500 capsule handoff --"
curl -sS -X POST "${BASE}/api/v1/ops/capsules/handoff-verify" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.capsuleHandoffVerify|{wave,passed}' 2>/dev/null || true

echo "-- 501 board + 502 gate --"
curl -sS -X POST "${BASE}/api/v1/ops/continuous-assurance/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.continuousAssuranceBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["ASSURANCE","COUNSEL","HANDOFF","TREND"],"maxGaps":999,"dryRun":true,"maxAssuranceFails":999,"minAssuranceSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("CONTINUOUS_ASSURANCE") or startswith("EU_SLA_ASSURANCE") or startswith("COUNSEL_HANDOFF") or startswith("QES_HANDOFF") or startswith("AUTHORITY_HANDOFF") or startswith("AUDITOR_HANDOFF") or startswith("READINESS_TREND") or startswith("MANUFACTURER_CONTINUOUS") or startswith("ARTICLE_COUNSEL") or startswith("GOLDEN_PATH_ASSURANCE") or startswith("CAPSULE_HANDOFF") or startswith("EU_GATE_ASSURANCE")))' 2>/dev/null || true

echo "== done =="
