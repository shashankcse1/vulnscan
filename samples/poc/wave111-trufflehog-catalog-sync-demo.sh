#!/usr/bin/env bash
# Wave 111 — TruffleHog detector / source catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 111 TruffleHog catalog sync → ${BASE} =="

echo "-- Sync sources + detectors (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/trufflehog/sources/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/trufflehog/detectors/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Sources"
curl -sS "${BASE}/api/v1/integrations/trufflehog/sources?q=trufflehog" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,sourceType,sourceVersion,detectorCount})}' 2>/dev/null || true

SRC_ID=$(curl -sS "${BASE}/api/v1/integrations/trufflehog/sources?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${SRC_ID:-}" ]]; then
  echo "-- Bind first source"
  curl -sS -X POST "${BASE}/api/v1/integrations/trufflehog/sources/${SRC_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Detectors + pull-mapped into trufflehog_detector_cache"
curl -sS "${BASE}/api/v1/integrations/trufflehog/detectors?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({detectorId,includeFilter,tags,severity,verifiedCue})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/trufflehog/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/trufflehog/cache/lookup?detectorId=Github" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({detectorId,verifiedCue,severity,sourceVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/trufflehog/sources/summary" "${HDR[@]}" \
  | jq '{sources,detectors,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 111 TruffleHog catalog lite (not TruffleHog Enterprise SaaS)"
echo "UI: Settings → Sync TruffleHog / TruffleHog pull-mapped"
