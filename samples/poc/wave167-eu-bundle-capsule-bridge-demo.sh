#!/usr/bin/env bash
# Wave 167 — EU auditor bundle → evidence capsule seal bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 167 EU bundle-capsule bridge → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/bundle-capsules/readiness" "${HDR[@]}" \
  | jq '(.euBundleCapsule//.)|{keysActive,bundlesReady,canSeal,wave,cue}' 2>/dev/null || true

echo "-- Generate auditor bundle"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/bundles/generate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '(.euBundle//.)|{id,remoteId,status,wave}' 2>/dev/null || true

echo "-- Seal bundle capsule"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/bundle-capsules/seal" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '(.euBundleCapsule//.)|{sealed,link,bundleId,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/bundle-capsules/summary" "${HDR[@]}" \
  | jq '(.euBundleCapsule//.)|{total,linked,failed,wave,cue}' 2>/dev/null || true

echo "OK — Wave 167 EU bundle-capsule bridge (not eIDAS / not SOAR / not Stella Ops)"
