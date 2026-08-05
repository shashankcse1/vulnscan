#!/usr/bin/env bash
# Wave 151 — CRA public Declaration of Conformity (DoC) download lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 151 CRA public DoC → ${BASE} =="

echo "-- Admin sync (forceSeed: Wave 146 sync+generate+sign + map public DoCs)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-docs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.publicDoc.upserted//.upserted),seed:(.publicDoc.seedProducts//.seedProducts),cue:(.publicDoc.cue//.cue)}' 2>/dev/null || true

echo "-- Admin publish (all seeded public DoCs)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-docs/publish" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{published:(.publicDoc.published//.published),ids:(.publicDoc.productRemoteIds//.productRemoteIds)}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/public-docs/summary" "${HDR[@]}" \
  | jq '{published:(.publicDoc.published//.published),wave:(.publicDoc.wave//.wave)}' 2>/dev/null || true

echo "-- Public DoC list (no API key required when GET /api/v1/public/cra is permitted)"
curl -sS "${BASE}/api/v1/public/cra/docs" \
  | jq '{count:(.publicDoc.count//.count),first:(.publicDoc.items//.items//[])[0]|{productRemoteId,manufacturerName,productName,productVersion,signedAt}}' 2>/dev/null || true

REMOTE_ID=$(curl -sS "${BASE}/api/v1/public/cra/docs" \
  | jq -r '(.publicDoc.items//.items//[])[0].productRemoteId // empty' 2>/dev/null || true)

if [[ -n "${REMOTE_ID:-}" ]]; then
  echo "-- Full signed DoC document ${REMOTE_ID}"
  curl -sS "${BASE}/api/v1/public/cra/docs/${REMOTE_ID}" \
    | jq '{product:(.publicDoc.productRemoteId//.productRemoteId),status:(.publicDoc.document.status//.document.status),hasSignatory:(.publicDoc.document.signatory!=null)}' 2>/dev/null || true
fi

echo "-- vulnscan-server signed DoC"
curl -sS "${BASE}/api/v1/public/cra/docs/vulnscan-server" \
  | jq '{product:(.publicDoc.productRemoteId//.productRemoteId),framework:(.publicDoc.document.framework//.document.framework),standards:((.publicDoc.document.standardsApplied//.document.standardsApplied//[])|length)}' 2>/dev/null || true

echo "-- edge-gateway-fw signed DoC"
curl -sS "${BASE}/api/v1/public/cra/docs/edge-gateway-fw" \
  | jq '{product:(.publicDoc.productRemoteId//.productRemoteId),conformity:(.publicDoc.document.conformityStatement//.document.conformityStatement|tostring|.[0:80])}' 2>/dev/null || true

echo "OK — Wave 151 CRA public DoC lite (not notified-body portal / not eIDAS / not legal filing SaaS)"
echo "UI: Settings → Sync public DoCs / Publish CRA DoC"
