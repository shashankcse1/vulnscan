#!/usr/bin/env bash
# Wave 120 — Chainguard / minimal base-image catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 120 Chainguard base-image catalog sync → ${BASE} =="

echo "-- Sync catalogs + images (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/chainguard/catalogs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/chainguard/images/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Catalogs"
curl -sS "${BASE}/api/v1/integrations/chainguard/catalogs?q=chainguard" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,catalogType,catalogVersion,imageCount})}' 2>/dev/null || true

CAT_ID=$(curl -sS "${BASE}/api/v1/integrations/chainguard/catalogs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${CAT_ID:-}" ]]; then
  echo "-- Bind first catalog"
  curl -sS -X POST "${BASE}/api/v1/integrations/chainguard/catalogs/${CAT_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Images + pull-mapped into chainguard_image_cache"
curl -sS "${BASE}/api/v1/integrations/chainguard/images?tags=java&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({imageRef,replaces,tags,version,title})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/chainguard/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup by imageRef + replaces token"
curl -sS "${BASE}/api/v1/integrations/chainguard/cache/lookup?imageRef=cgr.dev/chainguard/jre" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({imageRef,replaces,title,catalogVersion})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/chainguard/cache/lookup?imageRef=openjdk" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({imageRef,replaces,title})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/chainguard/catalogs/summary" "${HDR[@]}" \
  | jq '{catalogs,images,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 120 Chainguard / minimal base-image catalog lite (not Chainguard Images / Enforce SaaS)"
echo "UI: Settings → Sync Chainguard / Chainguard pull-mapped"
