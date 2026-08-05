#!/usr/bin/env bash
# Wave 166 — CRA public risk-class transparency lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 166 CRA public risk-class transparency → ${BASE} =="

echo "-- Admin sync (forceSeed: null-safe Wave 161 risk-class catalog)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-risk-classes/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.publicRiskClass.upserted//.upserted),seed:(.publicRiskClass.seedProducts//.seedProducts),cue:(.publicRiskClass.cue//.cue)}' 2>/dev/null || true

echo "-- Admin publish (all seeded public risk-classes)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-risk-classes/publish" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '{published:(.publicRiskClass.published//.published),ids:(.publicRiskClass.productRemoteIds//.productRemoteIds)}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/public-risk-classes/summary" "${HDR[@]}" \
  | jq '{total:(.publicRiskClass.total//.total),published:(.publicRiskClass.published//.published),critical:(.publicRiskClass.critical//.critical),important:(.publicRiskClass.important//.important),ceMarked:(.publicRiskClass.ceMarked//.ceMarked),wave:(.publicRiskClass.wave//.wave)}' 2>/dev/null || true

echo "-- Anonymous public list (no API key required when GET /api/v1/public/cra is permitted)"
curl -sS "${BASE}/api/v1/public/cra/risk-classes" \
  | jq '{count:(.publicRiskClass.count//.count),first:(.publicRiskClass.items//.items//[])[0]|{productRemoteId,riskClass,ceMarking,publicToken}}' 2>/dev/null || true

REMOTE_ID=$(curl -sS "${BASE}/api/v1/public/cra/risk-classes" \
  | jq -r '(.publicRiskClass.items//.items//[])[0].productRemoteId // empty' 2>/dev/null || true)

if [[ -n "${REMOTE_ID:-}" ]]; then
  echo "-- Public risk-class detail ${REMOTE_ID}"
  curl -sS "${BASE}/api/v1/public/cra/risk-classes/${REMOTE_ID}" \
    | jq '{product:(.publicRiskClass.productRemoteId//.productRemoteId),riskClass:(.publicRiskClass.riskClass//.riskClass),ceMarking:(.publicRiskClass.ceMarking//.ceMarking),intendedUseCue:(.publicRiskClass.intendedUseCue//.intendedUseCue|tostring|.[0:80])}' 2>/dev/null || true
fi

echo "-- vulnscan-server public risk-class"
curl -sS "${BASE}/api/v1/public/cra/risk-classes/vulnscan-server" \
  | jq '{product:(.publicRiskClass.productRemoteId//.productRemoteId),riskClass:(.publicRiskClass.riskClass//.riskClass),ceMarking:(.publicRiskClass.ceMarking//.ceMarking)}' 2>/dev/null || true

echo "-- edge-gateway-fw public risk-class"
curl -sS "${BASE}/api/v1/public/cra/risk-classes/edge-gateway-fw" \
  | jq '{product:(.publicRiskClass.productRemoteId//.productRemoteId),riskClass:(.publicRiskClass.riskClass//.riskClass),ceMarking:(.publicRiskClass.ceMarking//.ceMarking)}' 2>/dev/null || true

echo "OK — Wave 166 CRA public risk-class transparency (not notified-body portal / not classification SaaS)"
echo "UI: Settings → Sync public risk-classes / Publish CRA risk-class"
