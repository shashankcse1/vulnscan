#!/usr/bin/env bash
# Wave 154 — MSSP per-customer EU compliance scorecard lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 154 MSSP EU scorecard → ${BASE} =="

echo "-- Sync MSSP customers + seed DRAFT scorecards (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/mssp/eu-scorecards/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{customersUpserted:(.msspEuScorecard.customersUpserted//.customersUpserted),scorecardsSeeded:(.msspEuScorecard.scorecardsSeeded//.scorecardsSeeded),cue:(.msspEuScorecard.cue//.cue)}' 2>/dev/null || true

echo "-- Generate READY scorecards per customer"
curl -sS -X POST "${BASE}/api/v1/mssp/eu-scorecards/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{generated:(.msspEuScorecard.generated//.generated),items:(.msspEuScorecard.items//.items//[])|map({customerRemoteId,grade,scorePercent,status})}' 2>/dev/null || true

echo "-- List scorecards"
curl -sS "${BASE}/api/v1/mssp/eu-scorecards?status=READY&limit=5" "${HDR[@]}" \
  | jq '{count:(.msspEuScorecard.count//.count),items:(.msspEuScorecard.items//.items//[])|map({customerRemoteId,grade,scorePercent,status})}' 2>/dev/null || true

SCORECARD_ID=$(curl -sS "${BASE}/api/v1/mssp/eu-scorecards?status=READY&limit=1" "${HDR[@]}" \
  | jq -r '(.msspEuScorecard.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${SCORECARD_ID:-}" ]]; then
  echo "-- Export scorecard ${SCORECARD_ID}"
  curl -sS "${BASE}/api/v1/mssp/eu-scorecards/${SCORECARD_ID}/export" "${HDR[@]}" \
    | jq '{status:(.msspEuScorecard.status//.status),export:(.msspEuScorecard.export//.export//{}|{format,wave,scorePercent,grade,customerRemoteId,gapCount:(.gaps//[]|length),modules:(.modules//[])|map({code,status,scorePercent})})}' 2>/dev/null || true
fi

echo "-- Readiness + summary"
curl -sS "${BASE}/api/v1/mssp/eu-scorecards/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.msspEuScorecard.scorePercent//.scorePercent),grade:(.msspEuScorecard.grade//.grade),customersWithReadyScorecard:(.msspEuScorecard.customersWithReadyScorecard//.customersWithReadyScorecard),cue:(.msspEuScorecard.cue//.cue)}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/mssp/eu-scorecards/summary" "${HDR[@]}" \
  | jq '{customers:(.msspEuScorecard.customers//.customers),scorecardsReady:(.msspEuScorecard.scorecardsReady//.scorecardsReady),avgScorePercent:(.msspEuScorecard.avgScorePercent//.avgScorePercent),wave:(.msspEuScorecard.wave//.wave)}' 2>/dev/null || true

echo "OK — Wave 154 MSSP EU scorecard lite (not full MSSP portal SaaS / not encrypted multi-tenant isolation product)"
echo "UI: Settings → Sync MSSP EU scorecards / Generate MSSP EU scorecard"
