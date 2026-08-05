#!/usr/bin/env bash
# Wave 100 — OWASP ZAP Automation Framework / ZAP Hub plan catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 100 ZAP AF / Hub sync → ${BASE} =="

echo "-- Sync plans (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/zap/plans/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Sync contexts (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/zap/contexts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- List plans"
curl -sS "${BASE}/api/v1/integrations/zap/plans?q=baseline" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,remoteId,scanMode,planKind})}' 2>/dev/null || true

PLAN_ID=$(curl -sS "${BASE}/api/v1/integrations/zap/plans?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -n "${PLAN_ID:-}" ]]; then
  echo "-- Bind first plan (autoCreate app)"
  curl -sS -X POST "${BASE}/api/v1/integrations/zap/plans/${PLAN_ID}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped into local ZAP policies"
curl -sS -X POST "${BASE}/api/v1/integrations/zap/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,items:(.items//[])|map({name,localPolicyId,applicationId})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/zap/plans/summary" "${HDR[@]}" \
  | jq '{plans,contexts,bound,pulled,localZapHubSource,cue}' 2>/dev/null || true

echo "OK — Wave 100 ZAP AF / Hub sync lite (not full ZAP Hub / Desktop AF / daemon SaaS)"
echo "UI: Settings → Sync ZAP Hub / ZAP Hub pull-mapped"
