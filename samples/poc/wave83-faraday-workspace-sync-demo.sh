#!/usr/bin/env bash
# Wave 83 — Faraday workspace / host catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 83 Faraday workspace sync → ${BASE} =="

echo "-- Sync workspaces + hosts (forceSeed lab / live FARADAY_URL+FARADAY_TOKEN when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"syncHosts":true}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- List / search workspaces"
curl -sS "${BASE}/api/v1/integrations/faraday/workspaces?q=acme&limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,bound,hostCount,vulnCount})}' 2>/dev/null || true

echo "-- Hosts"
curl -sS "${BASE}/api/v1/integrations/faraday/hosts?limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,ip,os,workspaceName})}' 2>/dev/null || true

FIRST=$(curl -sS "${BASE}/api/v1/integrations/faraday/workspaces?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')
if [[ -n "$FIRST" ]]; then
  echo "-- Bind first workspace → local application"
  curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/${FIRST}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Export-mapped (Faraday JSON lite for bound workspaces)"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/export-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"limit":5}' \
  | jq '{exported,boundConsidered,cue}' 2>/dev/null || true

echo "-- Import-mapped (seed vulns → IMPORT scan when Faraday unset)"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/import-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5}' \
  | jq '{imported,items:(.items//[])|map({name,mode,scanId}),cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/faraday/workspaces/summary" "${HDR[@]}" \
  | jq '{workspaces,bound,hosts,exported,imported,cue}' 2>/dev/null || true

echo "OK — Wave 83 Faraday workspace sync lite (not full Faraday bidirectional SaaS)"
