#!/usr/bin/env bash
# Wave 105 — EPSS / CISA KEV threat-intel feed catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 105 EPSS / CISA KEV feed sync → ${BASE} =="

echo "-- Sync feeds + entries (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/threat-intel/feeds/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/threat-intel/entries/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Feeds"
curl -sS "${BASE}/api/v1/integrations/threat-intel/feeds?q=kev" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,feedType,entryCount})}' 2>/dev/null || true

FEED_ID=$(curl -sS "${BASE}/api/v1/integrations/threat-intel/feeds?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${FEED_ID:-}" ]]; then
  echo "-- Bind first feed"
  curl -sS -X POST "${BASE}/api/v1/integrations/threat-intel/feeds/${FEED_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Entries + pull-mapped into threat_intel_cache"
curl -sS "${BASE}/api/v1/integrations/threat-intel/entries?kev=true&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({cveId,kev,epss,severityCue})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/threat-intel/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":8,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/threat-intel/feeds/summary" "${HDR[@]}" \
  | jq '{feeds,entries,kevEntries,bound,pulled,localCache,localCacheKev,cue}' 2>/dev/null || true

echo "OK — Wave 105 EPSS/KEV feed lite (not commercial VPR SaaS)"
echo "UI: Settings → Sync EPSS/KEV / EPSS/KEV pull-mapped"
