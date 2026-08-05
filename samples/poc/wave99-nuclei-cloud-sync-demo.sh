#!/usr/bin/env bash
# Wave 99 — Nuclei / ProjectDiscovery Cloud templateset sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 99 Nuclei Cloud sync → ${BASE} =="

echo "-- Sync templatesets (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/nuclei/templatesets/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Sync templates (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/nuclei/templates/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- List templatesets"
curl -sS "${BASE}/api/v1/integrations/nuclei/templatesets?q=cve" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,remoteId,tags})}' 2>/dev/null || true

TS_ID=$(curl -sS "${BASE}/api/v1/integrations/nuclei/templatesets?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${TS_ID:-}" ]]; then
  echo "-- Bind first templateset (autoCreate app)"
  curl -sS -X POST "${BASE}/api/v1/integrations/nuclei/templatesets/${TS_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped into local Nuclei templatesets"
curl -sS -X POST "${BASE}/api/v1/integrations/nuclei/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,items:(.items//[])|map({name,localTemplatesetId,applicationId})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/nuclei/templatesets/summary" "${HDR[@]}" \
  | jq '{templatesets,templates,bound,pulled,localCloudSource,cue}' 2>/dev/null || true

echo "OK — Wave 99 Nuclei Cloud sync lite (not full ProjectDiscovery Cloud / nuclei-templates marketplace SaaS)"
echo "UI: Settings → Sync Nuclei Cloud / Nuclei Cloud pull-mapped"
