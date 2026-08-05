#!/usr/bin/env bash
# Wave 136 — EUVD / EU-sovereign vulnerability feed catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 136 EUVD catalog sync → ${BASE} =="

echo "-- Sync feeds + advisories (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/euvd/feeds/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,catalogSync,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/euvd/advisories/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Feeds"
curl -sS "${BASE}/api/v1/integrations/euvd/feeds?q=euvd" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,feedType,feedVersion,advisoryCount})}' 2>/dev/null || true

FEED_ID=$(curl -sS "${BASE}/api/v1/integrations/euvd/feeds?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${FEED_ID:-}" ]]; then
  echo "-- Bind first feed"
  curl -sS -X POST "${BASE}/api/v1/integrations/euvd/feeds/${FEED_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Advisories + pull-mapped into euvd_advisory_cache"
curl -sS "${BASE}/api/v1/integrations/euvd/advisories?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({vulnId,aliasCve,severity,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/euvd/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup (EUVD id + CVE alias)"
curl -sS "${BASE}/api/v1/integrations/euvd/cache/lookup?vulnId=EUVD-2024-0003" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({vulnId,aliasCve,severity,title})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/euvd/cache/lookup?cve=CVE-2021-44228" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({vulnId,aliasCve})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/euvd/feeds/summary" "${HDR[@]}" \
  | jq '{feeds,advisories,bound,pulled,localCache,catalogSync,cue}' 2>/dev/null || true

echo "OK — Wave 136 EUVD catalog lite (not ENISA EUVD SaaS / not full NVD replacement)"
echo "UI: Settings → Sync EUVD / EUVD pull-mapped"
