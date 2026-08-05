#!/usr/bin/env bash
# Wave 107 — SPDX License List catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 107 SPDX License List sync → ${BASE} =="

echo "-- Sync lists + licenses (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/spdx/lists/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/spdx/licenses/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Lists"
curl -sS "${BASE}/api/v1/integrations/spdx/lists?q=spdx" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,listVersion,licenseCount})}' 2>/dev/null || true

LIST_ID=$(curl -sS "${BASE}/api/v1/integrations/spdx/lists?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${LIST_ID:-}" ]]; then
  echo "-- Bind first list"
  curl -sS -X POST "${BASE}/api/v1/integrations/spdx/lists/${LIST_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Licenses + pull-mapped into spdx_license_cache"
curl -sS "${BASE}/api/v1/integrations/spdx/licenses?osi=true&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({licenseId,osiApproved,categoryCue,deprecated})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/spdx/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/spdx/lists/summary" "${HDR[@]}" \
  | jq '{lists,licenses,osiApproved,bound,pulled,localCache,localCacheOsi,cue}' 2>/dev/null || true

echo "OK — Wave 107 SPDX License List lite (not Mend/FOSSA SaaS)"
echo "UI: Settings → Sync SPDX licenses / SPDX pull-mapped"
