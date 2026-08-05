#!/usr/bin/env bash
# Wave 181 — EU article traceability registry lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 181 EU article traceability → ${BASE} =="

echo "-- Sync (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/articles/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euArticles//.)|{articlesSeeded,controlsSeeded,bindingsEvaluated,wave,cue}' 2>/dev/null || true

echo "-- List articles"
curl -sS "${BASE}/api/v1/compliance/eu/articles?limit=20" "${HDR[@]}" \
  | jq '(.euArticles//.)|{count,items:[.items[]|{code,framework,scorePercent,status}]}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/articles/summary" "${HDR[@]}" \
  | jq '(.euArticles//.)|{articles,bindingsTotal,bindingsPresent,bindingsGap,wave}' 2>/dev/null || true

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/articles/readiness" "${HDR[@]}" \
  | jq '(.euArticles//.)|{scorePercent,articlesTotal,gapCount,wave,cue}' 2>/dev/null || true

echo "-- Export (board pack)"
curl -sS "${BASE}/api/v1/compliance/eu/articles/export" "${HDR[@]}" \
  | jq '(.euArticles//.).export|{format,scorePercent,articlesTotal}' 2>/dev/null || true

echo "OK — Wave 181 EU article traceability (not legal opinion / not notified-body certification)"
