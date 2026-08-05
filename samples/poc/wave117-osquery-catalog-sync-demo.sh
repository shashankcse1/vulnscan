#!/usr/bin/env bash
# Wave 117 — osquery pack / query catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 117 osquery catalog sync → ${BASE} =="

echo "-- Sync packs + queries (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/osquery/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/osquery/queries/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Packs"
curl -sS "${BASE}/api/v1/integrations/osquery/packs?q=osquery" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packType,packVersion,queryCount})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/osquery/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack"
  curl -sS -X POST "${BASE}/api/v1/integrations/osquery/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Queries + pull-mapped into osquery_query_cache"
curl -sS "${BASE}/api/v1/integrations/osquery/queries?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({queryName,platform,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/osquery/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/osquery/cache/lookup?queryName=listening_ports" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({queryName,platform,severity,packVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/osquery/packs/summary" "${HDR[@]}" \
  | jq '{packs,queries,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 117 osquery pack catalog lite (not Fleet / Kolide / osquery SaaS)"
echo "UI: Settings → Sync osquery / osquery pull-mapped"
