#!/usr/bin/env bash
# Wave 53 — configurable RiskScorer weights: get, presets, preview, put, rescore, reset
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 53 risk weights → ${BASE} =="

echo "-- Current weights"
curl -sS "${BASE}/api/v1/risk/weights" "${HDR[@]}" \
  | jq '{customized,weights:{kevBoost:.weights.kevBoost,exposurePublic:.weights.exposurePublic,reachable:.weights.reachable},cue}' 2>/dev/null || true

echo "-- Presets"
curl -sS "${BASE}/api/v1/risk/weights/presets" "${HDR[@]}" \
  | jq '{balanced:.balanced.kevBoost,exploitFirst:.exploitFirst.kevBoost,exposureFirst:.exposureFirst.exposurePublic,cue}' 2>/dev/null || true

echo "-- Preview (HIGH + PUBLIC + KEV)"
curl -sS -X POST "${BASE}/api/v1/risk/weights/preview" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"severity":"HIGH","exposure":"PUBLIC","kev":true}' \
  | jq '{scoreProposed,scoreCurrent,scoreDefaults,deltaVsCurrent,cue}' 2>/dev/null || true

echo "-- Apply exploitFirst preset"
curl -sS -X POST "${BASE}/api/v1/risk/weights/presets/exploitFirst" "${HDR[@]}" \
  | jq '{preset,customized,weights:{kevBoost:.weights.kevBoost,epssMaxBoost:.weights.epssMaxBoost},cue}' 2>/dev/null || true

echo "-- Rescore sample (dry-run)"
curl -sS -X POST "${BASE}/api/v1/risk/weights/rescore" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"limit":10}' \
  | jq '{dryRun,count,raised,lowered,cue}' 2>/dev/null || true

echo "-- Reset to defaults"
curl -sS -X POST "${BASE}/api/v1/risk/weights/reset" "${HDR[@]}" \
  | jq '{reset,customized,weights:{kevBoost:.weights.kevBoost},cue}' 2>/dev/null || true

echo "OK — Wave 53 risk weights (tenant multipliers; not full VPR SaaS)"
