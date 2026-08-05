#!/usr/bin/env bash
# Wave 108 — Trivy vulnerability DB catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 108 Trivy DB catalog sync → ${BASE} =="

echo "-- Sync mirrors + advisories (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/trivy/mirrors/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/trivy/advisories/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Mirrors"
curl -sS "${BASE}/api/v1/integrations/trivy/mirrors?q=trivy" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,mirrorType,dbVersion,advisoryCount})}' 2>/dev/null || true

MIRROR_ID=$(curl -sS "${BASE}/api/v1/integrations/trivy/mirrors?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${MIRROR_ID:-}" ]]; then
  echo "-- Bind first mirror"
  curl -sS -X POST "${BASE}/api/v1/integrations/trivy/mirrors/${MIRROR_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Advisories + pull-mapped into trivy_db_cache"
curl -sS "${BASE}/api/v1/integrations/trivy/advisories?severity=CRITICAL&limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({vulnId,packageName,ecosystem,severity})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/trivy/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":10,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Cache lookup"
curl -sS "${BASE}/api/v1/integrations/trivy/cache/lookup?vulnId=CVE-2021-44228" "${HDR[@]}" \
  | jq '{found,count,items:(.items//[])|map({vulnId,packageName,severity,dbVersion})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/trivy/mirrors/summary" "${HDR[@]}" \
  | jq '{mirrors,advisories,bound,pulled,localCache,cue}' 2>/dev/null || true

echo "OK — Wave 108 Trivy DB catalog lite (not Aqua/Trivy Enterprise SaaS)"
echo "UI: Settings → Sync Trivy DB / Trivy DB pull-mapped"
