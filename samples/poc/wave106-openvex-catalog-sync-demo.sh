#!/usr/bin/env bash
# Wave 106 — OpenVEX document catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 106 OpenVEX catalog sync → ${BASE} =="

echo "-- Sync documents + statements (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/openvex/documents/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/openvex/statements/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Documents"
curl -sS "${BASE}/api/v1/integrations/openvex/documents?q=lodash" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({remoteId,name,statementCount,author})}' 2>/dev/null || true

DOC_ID=$(curl -sS "${BASE}/api/v1/integrations/openvex/documents?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${DOC_ID:-}" ]]; then
  echo "-- Bind first document"
  curl -sS -X POST "${BASE}/api/v1/integrations/openvex/documents/${DOC_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Statements + pull-mapped into suppressions"
curl -sS "${BASE}/api/v1/integrations/openvex/statements?limit=5" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({vulnerability,status,justification})}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/integrations/openvex/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/openvex/documents/summary" "${HDR[@]}" \
  | jq '{documents,statements,bound,pulled,byStatus,cue}' 2>/dev/null || true

echo "OK — Wave 106 OpenVEX catalog lite (not OpenVEX Hub SaaS)"
echo "UI: Settings → Sync OpenVEX / OpenVEX pull-mapped"
