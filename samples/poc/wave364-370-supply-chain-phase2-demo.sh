#!/usr/bin/env bash
# Waves 364–370 — Supply-chain Phase 2 (GUAC-lite, Scorecard, AllStar, SLSA tracker, attest store, release checklist)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 364–370 Supply-chain Phase 2 @ ${BASE} =="

echo "-- 364 GUAC collect --"
curl -sS -X POST "${BASE}/api/v1/supply-chain/guac/collect" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.guacCollect|{wave,nodesCollected,edgesCollected}' 2>/dev/null || true

echo "-- 365 OpenSSF Scorecard --"
curl -sS -X POST "${BASE}/api/v1/integrations/openssf-scorecard/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true,"minScore":5}' \
  | jq '.openssfScorecard|{wave,passed,repoCount,failureCount}' 2>/dev/null || true

echo "-- 366 AllStar --"
curl -sS -X POST "${BASE}/api/v1/integrations/allstar/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.allStar|{wave,passed,failureCount}' 2>/dev/null || true

echo "-- 367 SLSA level board --"
curl -sS -X POST "${BASE}/api/v1/supply-chain/slsa/level-tracker/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceSeed":true}' \
  | jq '.slsaLevelTrackerSync|{wave,count}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/supply-chain/slsa/level-tracker/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"minLevel":2}' \
  | jq '.slsaLevelBoard|{wave,subjectCount,belowMin,passed}' 2>/dev/null || true

echo "-- 368 attestation store --"
curl -sS -X POST "${BASE}/api/v1/supply-chain/attestations/store/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.attestationStoreSync|{wave,count}' 2>/dev/null || true

echo "-- 369 release checklist --"
curl -sS -X POST "${BASE}/api/v1/supply-chain/release-checklist/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"maxFailedChecks":99,"minScore":0,"minSlsaLevel":0}' \
  | jq '.releaseChecklist|{wave,passed,failedChecks,checkCount}' 2>/dev/null || true

echo "-- 370 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "GUAC_COLLECTOR_LITE" or . == "OPENSF_SCORECARD_LITE" or . == "ALLSTAR_POLICY_LITE" or . == "SLSA_LEVEL_TRACKER_LITE" or . == "ATTESTATION_STORE_LAB_LITE" or . == "RELEASE_CHECKLIST_LITE"))' 2>/dev/null || true

echo "== Wave 364–370 demo done =="
