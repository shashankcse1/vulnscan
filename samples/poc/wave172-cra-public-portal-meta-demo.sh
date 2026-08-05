#!/usr/bin/env bash
# Wave 172 — CRA public manufacturer portal meta pack lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 172 CRA public portal meta → ${BASE} =="

echo "-- Admin sync (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/portal/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.publicPortal//.)|{counts,links:{portal,reportMeta,sboms,docs},wave,cue}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/portal/summary" "${HDR[@]}" \
  | jq '(.publicPortal//.)|{orgName,counts,links:{index,advisories},wave,cue}' 2>/dev/null || true

echo "-- Anonymous public portal"
curl -sS "${BASE}/api/v1/public/cra/portal" \
  | jq '(.publicPortal//.)|{org,counts,links:{portal,reportMeta,riskClasses},wave,cue}' 2>/dev/null || true

echo "OK — Wave 172 CRA public portal meta (not CMS / not notified-body portal)"
