#!/usr/bin/env bash
# Wave 156 — CRA public DoC + SBOM combined transparency index
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 156 CRA public transparency index → ${BASE} =="

echo "-- Admin sync (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-index/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.publicIndex//.)|{indexed,publishedSboms,publishedDocs,wave,cue}' 2>/dev/null || true

echo "-- Admin summary"
curl -sS "${BASE}/api/v1/compliance/cra/public-index/summary" "${HDR[@]}" \
  | jq '(.publicIndex//.)|{activeProducts,sbomPublished,docPublished,fullTransparency,wave,cue}' 2>/dev/null || true

echo "-- Anonymous public index"
curl -sS "${BASE}/api/v1/public/cra/index" \
  | jq '(.publicIndex//.)|{count,items:[.items[0]?]|{remoteId,sbomPublished,docPublished,dossierExcerptCount,transparencyScore},wave,cue}' 2>/dev/null || true

echo "OK — Wave 156 CRA public transparency index (not notified-body portal / not ENISA registry SaaS)"
