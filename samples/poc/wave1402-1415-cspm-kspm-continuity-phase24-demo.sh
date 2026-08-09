#!/usr/bin/env bash
# Waves 1402–1415 — CSPM/KSPM Continuity Phase 24
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 1402–1415 CSPM/KSPM Continuity Phase 24 @ ${BASE} =="

curl -sS -X POST "${BASE}/api/v1/compliance/cspm/scout/import" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.cspmScoutSuiteImport|{wave,passed,cloud}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/cspm/steampipe/sql-library" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.cspmSteampipeSqlLibrary|{wave,passed,queries}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/cspm/toxic-combo/library" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.cspmToxicComboLibrary|{wave,passed,combos}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/kspm/admission/report-only" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.kspmAdmissionReportOnly|{wave,passed,mode}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/ops/cspm-kspm/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.cspmKspmContinuityBoard|{wave,passed,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["SCOUT","STEAM","TOXIC","ADMITR"],"maxGaps":999,"dryRun":true,"maxCspmKspmFails":999,"minCspmKspmSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "== done =="
