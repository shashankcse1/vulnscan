#!/usr/bin/env bash
# Waves 336–342 — EU OSS evidence deepen V (kube-hunter/osquery/Falco Art.21, Wazuh early-warning, Art.21 gate, OpenVEX Art.20)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 336–342 EU OSS evidence deepen V @ ${BASE} =="

echo "-- 336 kube-hunter → Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-kube-hunter" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures}' 2>/dev/null || true

echo "-- 337 osquery → Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-osquery" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures}' 2>/dev/null || true

echo "-- 338 Wazuh → NIS2 Art.23 early-warning --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/incidents/from-wazuh" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2EarlyWarning|{wave,earlyWarningCount}' 2>/dev/null || true

echo "-- 339 Evidence-gate Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["ART21"],"minArt21Present":1,"maxGaps":999,"dryRun":true}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 340 Falco → Art.21 --"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/art21/evidence/from-falco" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.nis2Art21Evidence|{wave,mappedMeasures}' 2>/dev/null || true

echo "-- 341 OpenVEX → Art.20 --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/art20/evidence/from-openvex" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.craArt20Evidence|{wave,mappedObligations}' 2>/dev/null || true

echo "-- 342 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "KUBE_HUNTER_ART21_LITE" or . == "OSQUERY_ART21_LITE" or . == "WAZUH_NIS2_EARLY_WARNING_LITE" or . == "EU_GATE_ART21_LITE" or . == "FALCO_EVAL_ART21_LITE" or . == "OPENVEX_ART20_LITE"))' 2>/dev/null || true

echo "== Wave 336–342 demo done =="
