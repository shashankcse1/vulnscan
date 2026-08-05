#!/usr/bin/env bash
# Waves 301–307 — EU OSS evidence bridges (Prowler→DORA, SARIF merge, sovereign pack, CI gate)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 301–307 EU OSS evidence bridge @ ${BASE} =="

echo "-- 301 Prowler evaluate --"
curl -sS -X POST "${BASE}/api/v1/integrations/prowler/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '{wave,evaluated,failed,mode}' 2>/dev/null || true

echo "-- 302 Prowler → DORA concentration --"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/roi/concentration/from-prowler" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true,"dryRun":true}' \
  | jq '.doraConcentrationEvidence|{wave,mappedProviders,failedChecks}' 2>/dev/null || true

echo "-- 303/304 SARIF merge + EU tags --"
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"forceSeed":true}' \
  | jq '.sarifMerge|{itemCount,multiSourceCount,wave}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/merge" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '.sarifMerge|{mergedCount,wave}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/aspm/sarif-merge/tag-articles" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '.sarifMerge|{taggedCount,wave}' 2>/dev/null || true

echo "-- 305 sovereign offline pack --"
curl -sS "${BASE}/api/v1/integrations/airgap/sovereign-pack/plan" "${HDR[@]}" \
  | jq '.sovereignPack|{readyCount,domainCount,steps,wave}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/sovereign-pack/build" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.sovereignPack|{domainCount,wave,packDigest:(.manifest.packDigest)}' 2>/dev/null || true

echo "-- 306 EU evidence gap CI gate --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"failOn":["CRA","NIS2"],"maxGaps":0,"dryRun":true}' \
  | jq '.euEvidenceGate|{passed,gapCount,wave}' 2>/dev/null || true

echo "-- 307 honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[]?.code] | map(select(. == "PROWLER_EVAL_LITE" or . == "SARIF_MERGE_BOARD_LITE" or . == "EU_EVIDENCE_CI_GATE_LITE" or . == "SOVEREIGN_OFFLINE_PACK_LITE"))' 2>/dev/null || true

echo "== Wave 301–307 demo done =="
