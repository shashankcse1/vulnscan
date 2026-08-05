#!/usr/bin/env bash
# Wave 141 — CRA Annex VII technical documentation dossier lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 141 CRA technical dossier → ${BASE} =="

echo "-- Sync dossiers (forceSeed products + dossier shells)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/dossiers/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{dossiersUpserted:(.dossier.dossiersUpserted//.dossiersUpserted),productsUpserted:(.dossier.productsUpserted//.productsUpserted),wave:(.dossier.wave//.wave)}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/cra/dossiers/summary" "${HDR[@]}" \
  | jq '{dossiers:(.dossier.dossiers//.dossiers),draft:(.dossier.draft//.draft),ready:(.dossier.ready//.ready)}' 2>/dev/null || true

echo "-- Generate dossiers (build Annex VII sections)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/dossiers/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{generated:(.dossier.generated//.generated),first:(.dossier.items//.items//[])[0]|{completenessPercent,sectionCount,status}}' 2>/dev/null || true

DOSSIER_ID=$(curl -sS "${BASE}/api/v1/compliance/cra/dossiers?limit=1" "${HDR[@]}" \
  | jq -r '(.dossier.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${DOSSIER_ID:-}" ]]; then
  echo "-- Export dossier ${DOSSIER_ID}"
  curl -sS "${BASE}/api/v1/compliance/cra/dossiers/${DOSSIER_ID}/export" "${HDR[@]}" \
    | jq '{completenessPercent:(.dossier.completenessPercent//.completenessPercent),sections:(.dossier.sections//.sections//[]|length),framework:(.dossier.export.framework//.export.framework)}' 2>/dev/null || true
fi

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/cra/dossiers/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.dossier.scorePercent//.scorePercent),dossiers:(.dossier.dossiers//.dossiers),gapCount:(.dossier.gapCount//.gapCount),wave:(.dossier.wave//.wave)}' 2>/dev/null || true

echo "OK — Wave 141 CRA Annex VII technical dossier lite (not notified-body certification SaaS / not full Annex VII CMS)"
echo "UI: Settings → Sync CRA dossiers / Generate CRA dossier"
