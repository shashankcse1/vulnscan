#!/usr/bin/env bash
# Wave 87 — ServiceNow field catalog + thin maps lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 87 ServiceNow field catalog → ${BASE} =="

echo "-- Sync catalog (forceSeed lab / live SERVICENOW_* when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/servicenow/field-catalog/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Search catalog (custom severity)"
curl -sS "${BASE}/api/v1/integrations/servicenow/field-catalog?q=severity&custom=true" "${HDR[@]}" \
  | jq '{count,customCount,systemCount,items:(.items//[])|map({fieldName,name,fieldType})}' 2>/dev/null || true

echo "-- Ensure field map + bind to catalog"
MAP=$(curl -sS -X POST "${BASE}/api/v1/integrations/servicenow/field-maps" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Severity SNOW bind","sourcePath":"finding.severity","snowFieldId":"u_severity","valueTransform":"SEVERITY_TO_URGENCY","direction":"BOTH"}')
echo "$MAP" | jq '{id,sourcePath,snowFieldId,provider}' 2>/dev/null || true
MAP_ID=$(echo "$MAP" | jq -r '.id // empty')

if [[ -n "$MAP_ID" ]]; then
  curl -sS -X POST "${BASE}/api/v1/integrations/servicenow/field-maps/${MAP_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"snowFieldId":"u_severity"}' \
    | jq '{mapId,snowFieldId,catalogName,fieldType,cue}' 2>/dev/null || true
fi

echo "-- Preview outbound incident fields"
curl -sS -X POST "${BASE}/api/v1/integrations/servicenow/field-maps/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"values":{"finding.severity":"HIGH","finding.cveId":"CVE-2024-0001"}}' \
  | jq '{mapCount,fields,cue}' 2>/dev/null || true

echo "-- Field sync dry-run"
curl -sS -X POST "${BASE}/api/v1/integrations/servicenow/tickets/INC000187/fields" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"values":{"finding.severity":"CRITICAL"}}' \
  | jq '{dryRun,fields,cue}' 2>/dev/null || true

echo "OK — Wave 87 ServiceNow field catalog lite (not full ITSM/CMDB SaaS)"
