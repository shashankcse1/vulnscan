#!/usr/bin/env bash
# Wave 182 — EU article evidence-completeness engine lite (extends Wave 181)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 182 EU article evidence-completeness → ${BASE} =="

echo "-- Ensure Wave 181 registry is seeded"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/articles/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' >/dev/null

echo "-- Per-article completeness scores"
curl -sS "${BASE}/api/v1/compliance/eu/articles/readiness" "${HDR[@]}" \
  | jq '(.euArticles//.)|{scorePercent,articlesTotal,articleScores:[.articleScores[]|{code,scorePercent,status}],gapCount}' 2>/dev/null || true

echo "-- Composite EU compliance readiness (ARTICLE_TRACE module)"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.).modules[]? | select(.code=="ARTICLE_TRACE")' 2>/dev/null || true

echo "-- Board-pack export shape (article-trace-board-pack.json)"
curl -sS "${BASE}/api/v1/compliance/eu/articles/export" "${HDR[@]}" \
  | jq '(.euArticles//.).export|{format,scorePercent,gapCount}' 2>/dev/null || true

echo "OK — Wave 182 EU article evidence-completeness (not legal opinion / not notified-body certification)"
