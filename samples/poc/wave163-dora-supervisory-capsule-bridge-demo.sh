#!/usr/bin/env bash
# Wave 163 — DORA supervisory pack → evidence capsule bridge
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 163 DORA supervisory capsule bridge → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/dora/supervisory-capsules/readiness" "${HDR[@]}" \
  | jq '(.doraCapsule//.)|{keysActive,supervisoryPacksReady,canSeal,wave,cue}' 2>/dev/null || true

echo "-- Sync (forceSeed + seal)"
curl -sS -X POST "${BASE}/api/v1/compliance/dora/supervisory-capsules/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.doraCapsule//.)|{sealed,packsEnsured,mode,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/dora/supervisory-capsules/summary" "${HDR[@]}" \
  | jq '(.doraCapsule//.)|{total,linked,failed,wave,cue}' 2>/dev/null || true

echo "OK — Wave 163 DORA supervisory capsule bridge (not ESMA filing / not eIDAS / not SOAR)"
