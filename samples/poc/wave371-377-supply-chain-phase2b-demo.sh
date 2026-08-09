#!/usr/bin/env bash
# Waves 371–377 — Supply-chain Phase 2b (Chainguard Art.13, zizmor, canvas, Scorecard Art.13, GUAC blast, gate)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 371–377 Supply-chain Phase 2b @ ${BASE} =="

echo "-- 371 Chainguard Art.13 board --"
curl -sS -X POST "${BASE}/api/v1/integrations/chainguard/art13/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.chainguardArt13Board|{wave,count}' 2>/dev/null || true

echo "-- 372 zizmor GHA evaluate --"
curl -sS -X POST "${BASE}/api/v1/integrations/zizmor/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.zizmor|{wave,passed,findingCount,failed}' 2>/dev/null || true

echo "-- 373 attack-path canvas --"
curl -sS -X POST "${BASE}/api/v1/cnapp/attack-paths/canvas" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"limit":5}' \
  | jq '.attackPathCanvas|{wave,nodeCount,edgeCount,pathCount}' 2>/dev/null || true

echo "-- 374 Scorecard→Art.13 evidence --"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/design-tags/from-scorecard" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true,"minScore":5}' \
  | jq '.craDesignTags|{wave,count}' 2>/dev/null || true

echo "-- 375 GUAC blast-radius --"
curl -sS -X POST "${BASE}/api/v1/supply-chain/guac/blast-radius" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"maxHops":3,"seed":"portfolio:default"}' \
  | jq '.guacBlastRadius|{wave,seed,reachedCount,edgeCount}' 2>/dev/null || true

echo "-- 376 evidence-gate SCORECARD|SLSA|RELEASE --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["SCORECARD","SLSA","RELEASE"],"maxGaps":999,"dryRun":true,"maxScorecardFailures":999,"maxSlsaBelowMin":999,"maxFailedChecks":99,"minScore":0,"minSlsaLevel":0}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- 377 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "CHAINGUARD_ART13_BOARD_LITE" or . == "ZIZMOR_GHA_EVAL_LITE" or . == "ATTACK_PATH_CANVAS_LITE" or . == "SCORECARD_ART13_EVIDENCE_LITE" or . == "GUAC_BLAST_RADIUS_LITE" or . == "EU_GATE_SCORECARD_SLSA_RELEASE_LITE"))' 2>/dev/null || true

echo "== Wave 371–377 demo done =="
