#!/usr/bin/env bash
# Wave 94 — Sonar Quality Gate branch/PR ref-status control-plane lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 94 Sonar QG refs → ${BASE} =="

echo "-- Ensure gate catalog + forceSeed ref sync (auto-binds main + PR:42)"
curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/refs/status/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,synced,checked,cue}' 2>/dev/null || true

echo "-- Ref bindings"
curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates/refs" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({refType,refName,lastStatus,sonarProjectKey})}' 2>/dev/null || true

GATE_ID=$(curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${GATE_ID:-}" ]]; then
  echo "-- Evaluate PR:99 with CRITICAL finding (expect ERROR)"
  curl -sS -X POST "${BASE}/api/v1/integrations/sonar/quality-gates/${GATE_ID}/refs/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"refType":"PULL_REQUEST","refName":"99","findings":[{"title":"Lab CRITICAL","severity":"CRITICAL","category":"SAST"}]}' \
    | jq '{passed,status,refType,refName,observationId,cue}' 2>/dev/null || true
fi

echo "-- Summary + export"
curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates/refs/summary" "${HDR[@]}" \
  | jq '{bindings,branch,pullRequest,statusOk,statusError,observations,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/sonar/quality-gates/refs/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:3])}' 2>/dev/null || true

echo "OK — Wave 94 Sonar QG ref-status lite (not Sonar branch/PR admin / webhook / Enterprise SaaS)"
echo "UI: Settings → Sonar QG refs"
