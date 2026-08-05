#!/usr/bin/env bash
# Wave 112 — Syft SBOM / package catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 112 Syft catalog sync → ${BASE} =="

echo "-- Sync catalogs + packages (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/syft/catalogs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/syft/packages/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Catalogs"
curl -sS "${BASE}/api/v1/integrations/syft/catalogs?q=syft" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,catalogType,catalogVersion,packageCount})}' 2>/dev/null || true

CAT_ID=$(curl -sS "${BASE}/api/v1/integrations/syft/catalogs?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${CAT_ID:-}" ]]; then
  echo "-- Bind first catalog"
  curl -sS -X POST "${BASE}/api/v1/integrations/syft/catalogs/${CAT_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Packages + pull-mapped into syft_package_cache"
curl -sS "${BASE}/api/v1/integrations/syft/packages?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({packageId,purl,tags,severity,version})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/syft/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/syft/cache/lookup?packageId=log4j-core" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({packageId,purl,severity,catalogVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/syft/catalogs/summary" "${HDR[@]}" \
  | jq '{catalogs,packages,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 112 Syft catalog lite (not Anchore Enterprise SaaS)"
echo "UI: Settings → Sync Syft / Syft pull-mapped"
