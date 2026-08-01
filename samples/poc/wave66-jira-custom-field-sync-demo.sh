#!/usr/bin/env bash
# Wave 66 — Jira custom-field sync lite (maps + preview + field PUT dry-run + attachment stub)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

TICKET_KEY="${TICKET_KEY:-VS-DEMO66}"

echo "== Wave 66 Jira custom-field sync → ${BASE} =="

echo "-- Create severity + CVE field maps"
SEV=$(curl -sS -X POST "${BASE}/api/v1/integrations/jira/field-maps" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Severity→Jira","sourcePath":"finding.severity","jiraFieldId":"customfield_10010","valueTransform":"SEVERITY_TO_JIRA","direction":"BOTH"}')
echo "$SEV" | jq '{id,sourcePath,jiraFieldId,valueTransform}' 2>/dev/null || true
MAP_ID=$(echo "$SEV" | jq -r '.id // empty')

curl -sS -X POST "${BASE}/api/v1/integrations/jira/field-maps" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"CVE id","sourcePath":"finding.cveId","jiraFieldId":"10020","direction":"OUTBOUND"}' \
  | jq '{id,jiraFieldId,sourcePath}' 2>/dev/null || true

echo "-- List maps"
curl -sS "${BASE}/api/v1/integrations/jira/field-maps" "${HDR[@]}" \
  | jq '{count,sourcePaths,sample:(.items[0]//null)|{name,sourcePath,jiraFieldId}}' 2>/dev/null || true

echo "-- Preview outbound fields"
curl -sS -X POST "${BASE}/api/v1/integrations/jira/field-maps/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"values":{"finding.severity":"HIGH","finding.cveId":"CVE-2024-9999"}}' \
  | jq '{fields,mapCount,cue}' 2>/dev/null || true

echo "-- Sync fields dry-run (set dryRun:false + JIRA_* for live PUT)"
curl -sS -X POST "${BASE}/api/v1/integrations/tickets/${TICKET_KEY}/fields" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"values":{"finding.severity":"CRITICAL","finding.cveId":"CVE-2024-0001"}}' \
  | jq '{ticketKey,dryRun,fields,cue}' 2>/dev/null || true

echo "-- Offline push (no JIRA_TOKEN → jira-offline delivery)"
curl -sS -X POST "${BASE}/api/v1/integrations/tickets/${TICKET_KEY}/fields" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"values":{"finding.severity":"MEDIUM"}}' \
  | jq '{ticketKey,delivery,cue}' 2>/dev/null || true

echo "-- Sync state"
curl -sS "${BASE}/api/v1/integrations/tickets/${TICKET_KEY}/fields/sync-state" "${HDR[@]}" \
  | jq '{count,items:(.items//[])[0:2]}' 2>/dev/null || true

echo "-- Inbound webhook with customfield"
curl -sS -X POST "${BASE}/api/v1/integrations/tickets/webhook" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"ticketKey\":\"${TICKET_KEY}\",\"provider\":\"jira\",\"status\":\"In Progress\",\"issue\":{\"key\":\"${TICKET_KEY}\",\"fields\":{\"customfield_10010\":\"High\",\"status\":{\"name\":\"In Progress\"}}}}" \
  | jq '{ticketKey,mappedStatus,customFields,cue}' 2>/dev/null || true

echo "-- Attachment stub"
curl -sS -X POST "${BASE}/api/v1/integrations/tickets/${TICKET_KEY}/attachments" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"filename":"evidence-wave66.txt","contentType":"text/plain","sizeBytes":128}' \
  | jq '{filename,mode,storageRef,cue}' 2>/dev/null || true

if [[ -n "$MAP_ID" ]]; then
  echo "-- Cleanup map ${MAP_ID}"
  curl -sS -X DELETE "${BASE}/api/v1/integrations/jira/field-maps/${MAP_ID}" "${HDR[@]}" \
    | jq '{deleted,id}' 2>/dev/null || true
fi

echo "OK — Wave 66 Jira custom-field sync lite (not full Jira field catalog / binary attachments)"
