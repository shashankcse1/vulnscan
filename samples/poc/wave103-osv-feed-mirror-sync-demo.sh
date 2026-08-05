#!/usr/bin/env bash
# Wave 103 — OSV ecosystem feed / mirror catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 103 OSV feed / mirror sync → ${BASE} =="

echo "-- Sync ecosystems + advisories (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/osv/ecosystems/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/osv/advisories/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Ecosystems"
curl -sS "${BASE}/api/v1/integrations/osv/ecosystems?q=maven" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,packageManager})}' 2>/dev/null || true

ECO_ID=$(curl -sS "${BASE}/api/v1/integrations/osv/ecosystems?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${ECO_ID:-}" ]]; then
  echo "-- Bind first ecosystem"
  curl -sS -X POST "${BASE}/api/v1/integrations/osv/ecosystems/${ECO_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Advisories + pull-mapped into Wave 76 cache"
curl -sS "${BASE}/api/v1/integrations/osv/advisories?limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,ecosystem,severity})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/osv/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/osv/ecosystems/summary" "${HDR[@]}" \
  | jq '{ecosystems,advisories,bound,pulled,localAdvisoryCache,cue}' 2>/dev/null || true

echo "OK — Wave 103 OSV feed mirror lite (not full OSV GCS / DT SaaS feed)"
echo "UI: Settings → Sync OSV feeds / OSV pull-mapped"
