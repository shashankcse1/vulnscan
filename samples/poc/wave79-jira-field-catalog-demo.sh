#!/usr/bin/env bash
# Wave 79 — Jira field catalog + attachment depth lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 79 Jira field catalog → ${BASE} =="

echo "-- Sync catalog (forceSeed lab / live JIRA_* when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/jira/field-catalog/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Search catalog (custom severity)"
curl -sS "${BASE}/api/v1/integrations/jira/field-catalog?q=severity&custom=true" "${HDR[@]}" \
  | jq '{count,customCount,systemCount,items:(.items//[])|map({jiraFieldId,name,fieldType})}' 2>/dev/null || true

echo "-- Ensure field map + bind to catalog"
MAP=$(curl -sS -X POST "${BASE}/api/v1/integrations/jira/field-maps" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Severity catalog bind","sourcePath":"finding.severity","jiraFieldId":"customfield_10010","valueTransform":"SEVERITY_TO_JIRA","direction":"BOTH"}')
echo "$MAP" | jq '{id,sourcePath,jiraFieldId}' 2>/dev/null || true
MAP_ID=$(echo "$MAP" | jq -r '.id // empty')

if [[ -n "$MAP_ID" ]]; then
  curl -sS -X POST "${BASE}/api/v1/integrations/jira/field-maps/${MAP_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"jiraFieldId":"customfield_10010"}' \
    | jq '{mapId,jiraFieldId,catalogName,fieldType,cue}' 2>/dev/null || true
fi

echo "-- Attachment stub with download cue"
ATT=$(curl -sS -X POST "${BASE}/api/v1/integrations/tickets/VS-DEMO79/attachments" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"filename":"evidence-wave79.pdf","contentType":"application/pdf","sizeBytes":2048}')
echo "$ATT" | jq '{id,filename,contentType,downloadCue,mimeValidated}' 2>/dev/null || true
ATT_ID=$(echo "$ATT" | jq -r '.id // empty')

if [[ -n "$ATT_ID" ]]; then
  curl -sS "${BASE}/api/v1/integrations/tickets/VS-DEMO79/attachments/${ATT_ID}" "${HDR[@]}" \
    | jq '{filename,downloadCue,downloadAvailable,downloadHint,cue}' 2>/dev/null || true
fi

echo "OK — Wave 79 Jira field catalog + attachment cues (not full Jira SaaS / binary upload)"
