#!/usr/bin/env bash
# Wave 125 — KICS query catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 125 KICS query catalog sync → ${BASE} =="

echo "-- Sync packs + queries (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/kics/packs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kics/queries/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Packs"
curl -sS "${BASE}/api/v1/integrations/kics/packs?q=kics" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packType,packVersion,queryCount})}' 2>/dev/null || true

PACK_ID=$(curl -sS "${BASE}/api/v1/integrations/kics/packs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PACK_ID:-}" ]]; then
  echo "-- Bind first pack"
  curl -sS -X POST "${BASE}/api/v1/integrations/kics/packs/${PACK_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Queries + pull-mapped into kics_query_cache"
curl -sS "${BASE}/api/v1/integrations/kics/queries?severity=HIGH&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({queryId,platform,category,severity,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/kics/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/kics/cache/lookup?queryId=s3_bucket_without_versioning&platform=terraform" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({queryId,platform,severity,title})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/kics/packs/summary" "${HDR[@]}" \
  | jq '{packs,queries,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 125 KICS query catalog lite (not Checkmarx One / KICS Cloud SaaS)"
echo "UI: Settings → Sync KICS / KICS pull-mapped"
echo "Also: Checkov CKV_* findings enrich from kics_query_cache when pulled"
