#!/usr/bin/env bash
# Wave 173 — MSSP EU scorecard → evidence capsule seal bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 173 MSSP EU scorecard-capsule bridge → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/mssp/eu-scorecard-capsules/readiness" "${HDR[@]}" \
  | jq '(.msspEuCapsule//.)|{keysActive,scorecardsReady,canSeal,wave,cue}' 2>/dev/null || true

echo "-- Sync + generate MSSP EU scorecards"
curl -sS -X POST "${BASE}/api/v1/mssp/eu-scorecards/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.msspEuScorecard//.)|{scorecardsSeeded,customersUpserted}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/mssp/eu-scorecards/generate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '(.msspEuScorecard//.)|{generated,items:(.items//[])|map({customerRemoteId,grade,scorePercent,status})}' 2>/dev/null || true

echo "-- Seal scorecard capsule"
curl -sS -X POST "${BASE}/api/v1/mssp/eu-scorecard-capsules/seal" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"dryRun":false}' \
  | jq '(.msspEuCapsule//.)|{sealed,link,scorecardId,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/mssp/eu-scorecard-capsules/summary" "${HDR[@]}" \
  | jq '(.msspEuCapsule//.)|{total,linked,failed,wave,cue}' 2>/dev/null || true

echo "OK — Wave 173 MSSP EU scorecard-capsule bridge (not MSSP portal SaaS / not eIDAS)"
