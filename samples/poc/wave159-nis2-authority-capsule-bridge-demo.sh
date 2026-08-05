#!/usr/bin/env bash
# Wave 159 — NIS2 authority pack → evidence capsule seal bridge
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 159 NIS2 authority-capsule bridge → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/nis2/authority-capsules/readiness" "${HDR[@]}" \
  | jq '(.authorityCapsule//.)|{canSeal,authorityPacksReady,wave,cue}' 2>/dev/null || true

echo "-- Sync (forceSeed + seal)"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/authority-capsules/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.authorityCapsule//.)|{packsEnsured,sealed,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/nis2/authority-capsules/summary" "${HDR[@]}" \
  | jq '(.authorityCapsule//.)|{linked,total,wave,cue}' 2>/dev/null || true

echo "OK — Wave 159 NIS2 authority-capsule bridge (not national CSIRT portal / not live ENISA filing)"
