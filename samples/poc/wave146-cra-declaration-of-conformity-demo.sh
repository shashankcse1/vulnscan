#!/usr/bin/env bash
# Wave 146 — CRA EU Declaration of Conformity (DoC) lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 146 CRA Declaration of Conformity → ${BASE} =="

echo "-- Sync DoC shells (forceSeed products + ACTIVE DoC shells)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/docs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{docsUpserted:(.doc.docsUpserted//.docsUpserted),productsUpserted:(.doc.productsUpserted//.productsUpserted),wave:(.doc.wave//.wave)}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/cra/docs/summary" "${HDR[@]}" \
  | jq '{docs:(.doc.docs//.docs),draft:(.doc.draft//.draft),ready:(.doc.ready//.ready),signed:(.doc.signed//.signed)}' 2>/dev/null || true

echo "-- Generate DoCs (build essential requirements + standards)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/docs/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{generated:(.doc.generated//.generated),first:(.doc.items//.items//[])[0]|{manufacturerName,status,productRemoteId}}' 2>/dev/null || true

DOC_ID=$(curl -sS "${BASE}/api/v1/compliance/cra/docs?limit=1" "${HDR[@]}" \
  | jq -r '(.doc.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${DOC_ID:-}" ]]; then
  echo "-- Sign DoC ${DOC_ID} (lab signature cue — NOT eIDAS)"
  curl -sS -X POST "${BASE}/api/v1/compliance/cra/docs/${DOC_ID}/sign" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"signatoryName":"Jane Doe","signatoryRole":"CEO","place":"Berlin, Germany","dryRun":false}' \
    | jq '{status:(.doc.status//.status),signatoryName:(.doc.signatoryName//.signatoryName),signedAt:(.doc.signedAt//.signedAt)}' 2>/dev/null || true

  echo "-- Export DoC ${DOC_ID}"
  curl -sS "${BASE}/api/v1/compliance/cra/docs/${DOC_ID}/export" "${HDR[@]}" \
    | jq '{status:(.doc.status//.status),standards:(.doc.export.standardsApplied//.export.standardsApplied//[]|length),essentialRequirements:(.doc.export.essentialRequirements//.export.essentialRequirements//[]|length),signatory:(.doc.export.signatory//.export.signatory//.signatoryName)}' 2>/dev/null || true
fi

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/cra/docs/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.doc.scorePercent//.scorePercent),docs:(.doc.docs//.docs),signed:(.doc.signed//.signed),gapCount:(.doc.gapCount//.gapCount),wave:(.doc.wave//.wave)}' 2>/dev/null || true

echo "OK — Wave 146 CRA EU Declaration of Conformity lite (not eIDAS qualified signature / not notified-body portal / not full legal DoC CMS)"
echo "UI: Settings → Sync CRA DoC / Generate CRA DoC"
