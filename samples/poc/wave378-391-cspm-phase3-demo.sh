#!/usr/bin/env bash
# Waves 378–391 — CSPM Phase 3 (Scout/Steampipe/OpenSCAP/live eval/timeline/watch/toxic/map/admission/board/gate)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 378–391 CSPM Phase 3 @ ${BASE} =="

echo "-- 378 Scout Suite --"
curl -sS -X POST "${BASE}/api/v1/integrations/scoutsuite/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.scoutSuite|{wave,passed,findingCount,failed}' 2>/dev/null || true

echo "-- 379 Steampipe query --"
curl -sS -X POST "${BASE}/api/v1/integrations/steampipe/query" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true,"queryId":"aws_public_s3"}' \
  | jq '.steampipeQuery|{wave,rowCount}' 2>/dev/null || true

echo "-- 380 OpenSCAP ingest --"
curl -sS -X POST "${BASE}/api/v1/integrations/openscap/ingest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.openScapIngest|{wave,count,failed}' 2>/dev/null || true

echo "-- 381 Prowler LIVE --"
curl -sS -X POST "${BASE}/api/v1/integrations/prowler/evaluate/live" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.prowlerLive|{wave,mode,failed}' 2>/dev/null || true

echo "-- 382 Kubescape LIVE --"
curl -sS -X POST "${BASE}/api/v1/integrations/kubescape/evaluate/live" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.kubescapeLive|{wave,mode,failed}' 2>/dev/null || true

echo "-- 383 asset timeline --"
curl -sS -X POST "${BASE}/api/v1/cnapp/assets/timeline" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"days":30,"limit":20}' \
  | jq '.cloudAssetTimeline|{wave,eventCount,assetCount}' 2>/dev/null || true

echo "-- 384 exposure watch --"
curl -sS -X POST "${BASE}/api/v1/cnapp/asm/exposure/watch" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"minRiskScore":70}' \
  | jq '.asmExposureWatch|{wave,raised}' 2>/dev/null || true

echo "-- 385 toxic-combo library --"
curl -sS -X POST "${BASE}/api/v1/cnapp/toxic-combos/reload" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '.toxicComboReload|{wave,reloaded}' 2>/dev/null || true

echo "-- 386 CSPM control map --"
curl -sS -X POST "${BASE}/api/v1/compliance/cspm/control-map/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.cspmControlMapSync|{wave,seeded}' 2>/dev/null || true

echo "-- 387 admission report-only --"
curl -sS -X POST "${BASE}/api/v1/integrations/admission/report-ingest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.admissionReportIngest|{wave,count,denies,mode}' 2>/dev/null || true

echo "-- 388 CSPM evidence board --"
curl -sS -X POST "${BASE}/api/v1/cnapp/cspm/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.cspmBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

echo "-- 389 attack-path CSPM export --"
curl -sS -X POST "${BASE}/api/v1/cnapp/attack-paths/canvas/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"includeCspm":true,"format":"graphviz","limit":5}' \
  | jq '.attackPathExport|{wave,format}' 2>/dev/null || true

echo "-- 390 evidence-gate CSPM|KSPM --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["CSPM","KSPM"],"maxGaps":999,"dryRun":true,"maxCspmFails":999,"minCspmSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 391 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "SCOUTSUITE_EVAL_LITE" or . == "CSPM_EVIDENCE_BOARD_LITE" or . == "EU_GATE_CSPM_KSPM_LITE" or . == "ADMISSION_REPORT_COLLECTOR_LITE"))' 2>/dev/null || true

echo "== Wave 378–391 demo done =="
