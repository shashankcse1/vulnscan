#!/usr/bin/env bash
# Waves 406–419 — CI/DX Phase 5 (pipeline plan/annotate/owners/cache/packs/break-glass/metrics/reachability/push-protection/SDK/outbox/board/gate)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 406–419 CI/DX Phase 5 @ ${BASE} =="

echo "-- 406 GH Actions pipeline plan --"
curl -sS -X POST "${BASE}/api/v1/ci/pipeline/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forge":"github"}' \
  | jq '.ciPipelinePlan|{wave,forge,stepCount}' 2>/dev/null || true

echo "-- 407 GitLab pipeline plan --"
curl -sS -X POST "${BASE}/api/v1/ci/pipeline/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forge":"gitlab"}' \
  | jq '.ciPipelinePlan|{wave,forge,stepCount}' 2>/dev/null || true

echo "-- 408 PR annotate --"
curl -sS -X POST "${BASE}/api/v1/ci/pr/annotate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.ciPrAnnotate|{wave,annotationCount}' 2>/dev/null || true

echo "-- 409 path owners --"
curl -sS -X POST "${BASE}/api/v1/ci/path-owners" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.ciPathOwners|{wave,pathCount}' 2>/dev/null || true

echo "-- 410 SCA cache plan --"
curl -sS -X POST "${BASE}/api/v1/ci/sca-cache/plan" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.ciScaCache|{wave,cacheHits,cacheMisses}' 2>/dev/null || true

echo "-- 411 policy packs sync --"
curl -sS -X POST "${BASE}/api/v1/ci/policy-packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceSeed":true}' \
  | jq '.ciPolicyPacks|{wave,seeded}' 2>/dev/null || true

echo "-- 412 break-glass request --"
curl -sS -X POST "${BASE}/api/v1/ci/break-glass/request" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"reason":"demo"}' \
  | jq '.ciBreakGlass|{wave,request}' 2>/dev/null || true

echo "-- 413 Fix-PR metrics --"
curl -sS -X POST "${BASE}/api/v1/ci/fix-pr/metrics" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '.fixPrMetrics|{wave,mergeRatePercent,merged}' 2>/dev/null || true

echo "-- 414 SCA reachability deepen --"
curl -sS -X POST "${BASE}/api/v1/ci/sca/reachability/deepen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"limit":10}' \
  | jq '.scaReachabilityDeepen|{wave,count,reachableCues}' 2>/dev/null || true

echo "-- 415 push-protection --"
curl -sS -X POST "${BASE}/api/v1/ci/push-protection/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"provider":"gitea"}' \
  | jq '.pushProtectionForge|{wave,provider,blockCount}' 2>/dev/null || true

echo "-- 416 DX SDK status --"
curl -sS "${BASE}/api/v1/ci/dx/sdk-status" "${HDR[@]}" \
  | jq '.dxSdkStatus|{wave,sdkCount}' 2>/dev/null || true

echo "-- 417 webhook outbox --"
curl -sS -X POST "${BASE}/api/v1/ci/webhooks/outbox" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"forceSeed":true}' \
  | jq '.webhookOutbox|{wave,enqueued}' 2>/dev/null || true

echo "-- 418 CI/DX board + gate --"
curl -sS -X POST "${BASE}/api/v1/ci/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.ciDxBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["CI","DX","PIPELINE"],"maxGaps":999,"dryRun":true,"maxCiFails":999,"minCiSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("CI_") or startswith("EU_GATE_CI") or .=="FIX_PR_METRICS_LITE" or .=="SCA_REACHABILITY_DEEPEN_LITE" or .=="PUSH_PROTECTION_FORGE_LITE" or .=="DX_SDK_STATUS_LITE" or .=="WEBHOOK_OUTBOX_LITE"))' 2>/dev/null || true

echo "== done =="
