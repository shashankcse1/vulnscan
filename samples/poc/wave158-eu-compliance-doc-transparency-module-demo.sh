#!/usr/bin/env bash
# Wave 158 — EU readiness DOC + PUBLIC_TRANSPARENCY modules
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 158 EU readiness DOC + public transparency modules → ${BASE} =="

echo "-- Seed public transparency index"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/public-index/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.publicIndex//.)|{indexed,publishedSboms,publishedDocs}' 2>/dev/null || true

echo "-- EU modules (DOC + PUBLIC_TRANSPARENCY)"
curl -sS "${BASE}/api/v1/compliance/eu/modules" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{count,doc:(.items[]|select(.code=="DOC")|{code,status,scorePercent}),public:(.items[]|select(.code=="PUBLIC_TRANSPARENCY")|{code,status,scorePercent})}' 2>/dev/null || true

echo "-- EU readiness composite"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,docScore,publicTransparencyScore,modulesCounted}' 2>/dev/null || true

echo "OK — Wave 158 EU readiness DOC + PUBLIC_TRANSPARENCY (no new Flyway)"
