#!/usr/bin/env bash
# Wave 91 — Sonar Quality Gate catalog + project-status sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 91 Sonar Quality Gates → ${BASE} =="

echo "-- Sync quality gate catalog (forceSeed or live SONAR_TOKEN/SONAR_URL)"
curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Catalog"
curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,isDefault,conditionCount,bound,lastStatus})}' 2>/dev/null || true

GATE_ID=$(curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${GATE_ID:-}" ]]; then
  echo "-- Bind first gate (autoCreate app)"
  curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/${GATE_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true,"sonarProjectKey":"wave91-demo"}' \
    | jq '{name,bound,applicationId,sonarProjectKey,cue}' 2>/dev/null || true

  echo "-- Evaluate against CRITICAL finding (expect ERROR)"
  curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/${GATE_ID}/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"findings":[{"title":"Lab CRITICAL","severity":"CRITICAL","category":"SAST"}]}' \
    | jq '{passed,status,name,observationId,cue}' 2>/dev/null || true
fi

echo "-- Status sync (bound apps)"
curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/status/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,synced,checked,cue}' 2>/dev/null || true

echo "-- Summary + export CSV"
curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates/summary" "${HDR[@]}" \
  | jq '{gates,bound,statusOk,statusError,observations,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:3])}' 2>/dev/null || true

echo "OK — Wave 91 Sonar Quality Gate catalog lite (not SonarQube Quality Gate SaaS)"
echo "UI: Settings → Sync Sonar QGs / Sonar QG status"
