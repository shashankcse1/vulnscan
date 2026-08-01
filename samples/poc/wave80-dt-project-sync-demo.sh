#!/usr/bin/env bash
# Wave 80 — Dependency-Track project catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 80 DT project sync → ${BASE} =="

echo "-- Sync project catalog (forceSeed lab / live VULNSCAN_DT_* when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/projects/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- List / search"
curl -sS "${BASE}/api/v1/integrations/dependency-track/projects?q=acme&limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,version,dtProjectUuid,bound})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/dependency-track/projects/summary" "${HDR[@]}" \
  | jq '{projects,bound,unbound,pulled,seedSource,liveSource,cue}' 2>/dev/null || true

FIRST=$(curl -sS "${BASE}/api/v1/integrations/dependency-track/projects?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')
if [[ -n "$FIRST" ]]; then
  echo "-- Bind first project → local application"
  curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/projects/${FIRST}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped (seed BOM when DT env unset)"
curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/projects/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5}' \
  | jq '{pulled,boundConsidered,items:(.items//[])|map({name,mode,error}),cue}' 2>/dev/null || true

echo "OK — Wave 80 DT project catalog sync lite (not full DT SaaS / finding bidirectional sync)"
