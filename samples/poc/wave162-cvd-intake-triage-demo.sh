#!/usr/bin/env bash
# Wave 162 — CVD reporter intake triage / abuse cues
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 162 CVD intake triage → ${BASE} =="

echo "-- Seed intake submissions"
curl -sS -X POST "${BASE}/api/v1/compliance/cvd/intake/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.intake//.)|{upserted,forceSeed,cue}' 2>/dev/null || true

echo "-- Evaluate triage heuristics"
curl -sS -X POST "${BASE}/api/v1/compliance/cvd/intake/triage/evaluate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '(.cvdTriage//.)|{evaluated,spamMarked,duplicateMarked,cleanMarked,wave,cue}' 2>/dev/null || true

echo "-- Triage summary"
curl -sS "${BASE}/api/v1/compliance/cvd/intake/triage/summary" "${HDR[@]}" \
  | jq '(.cvdTriage//.)|{total,pending,spam,duplicate,clean,wave,cue}' 2>/dev/null || true

echo "OK — Wave 162 CVD intake triage (not captcha SaaS / not HackerOne / not email MTA)"
