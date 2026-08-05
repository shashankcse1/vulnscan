#!/usr/bin/env bash
# Wave 149 — CRA public dossier section excerpts lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 149 CRA public dossier excerpts → ${BASE} =="

echo "-- Admin sync (forceSeed excerpts for ACTIVE products)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-dossiers/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.publicDossierExcerpt.upserted//.upserted),sections:(.publicDossierExcerpt.sectionCodes//.sectionCodes),cue:(.publicDossierExcerpt.cue//.cue)}' 2>/dev/null || true

echo "-- Admin publish (all seeded excerpts)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-dossiers/publish" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{published:(.publicDossierExcerpt.published//.published),ids:(.publicDossierExcerpt.productRemoteIds//.productRemoteIds)}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/public-dossiers/summary" "${HDR[@]}" \
  | jq '{published:(.publicDossierExcerpt.published//.published),products:(.publicDossierExcerpt.productsWithExcerpts//.productsWithExcerpts),wave:(.publicDossierExcerpt.wave//.wave)}' 2>/dev/null || true

echo "-- Public dossier list (no API key required when GET /api/v1/public/cra is permitted)"
curl -sS "${BASE}/api/v1/public/cra/dossiers" \
  | jq '{count:(.publicDossierExcerpt.count//.count),first:(.publicDossierExcerpt.items//.items//[])[0]|{productRemoteId,excerptCount,sectionCodes}}' 2>/dev/null || true

REMOTE_ID=$(curl -sS "${BASE}/api/v1/public/cra/dossiers" \
  | jq -r '(.publicDossierExcerpt.items//.items//[])[0].productRemoteId // empty' 2>/dev/null || true)

if [[ -n "${REMOTE_ID:-}" ]]; then
  echo "-- Published excerpts ${REMOTE_ID}"
  curl -sS "${BASE}/api/v1/public/cra/dossiers/${REMOTE_ID}" \
    | jq '{product:(.publicDossierExcerpt.productRemoteId//.productRemoteId),sections:((.publicDossierExcerpt.sections//.sections//[])|length),firstSection:(.publicDossierExcerpt.sections//.sections//[])[0]|{sectionCode,status,title}}' 2>/dev/null || true
fi

echo "-- vulnscan-server SUPPORT + VULN_HANDLING cues"
curl -sS "${BASE}/api/v1/public/cra/dossiers/vulnscan-server" \
  | jq '{excerptCount:(.publicDossierExcerpt.excerptCount//.excerptCount),sections:[(.publicDossierExcerpt.sections//.sections//[])[].sectionCode]}' 2>/dev/null || true

echo "-- edge-gateway-fw CONFORMITY cue"
curl -sS "${BASE}/api/v1/public/cra/dossiers/edge-gateway-fw" \
  | jq '{sections:[(.publicDossierExcerpt.sections//.sections//[])[]|{code:.sectionCode,status:.status}]}' 2>/dev/null || true

echo "OK — Wave 149 CRA public dossier excerpts lite (not full public Annex VII CMS / not notified-body portal)"
echo "UI: Settings → Sync public dossier excerpts / Publish public dossiers"
