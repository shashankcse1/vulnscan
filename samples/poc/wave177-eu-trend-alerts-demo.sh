#!/usr/bin/env bash
# Wave 177 — EU readiness trend → alert bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 177 EU trend alerts → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/trends/alerts/readiness" "${HDR[@]}" \
  | jq '(.euTrendAlerts//.)|{canEvaluate,trendBoardAvailable,wave,cue}' 2>/dev/null || true

echo "-- Evaluate (forceSeed)"
EVAL=$(curl -sS -X POST "${BASE}/api/v1/compliance/eu/trends/alerts/evaluate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}')
echo "$EVAL" | jq '(.euTrendAlerts//.)|{evaluated,alertsCreated,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/trends/alerts/summary" "${HDR[@]}" \
  | jq '(.euTrendAlerts//.)|{total,open,gradeDrop,scoreDrop,gapRise,wave,cue}' 2>/dev/null || true

ALERT_ID=$(echo "$EVAL" | jq -r '(.euTrendAlerts//.).items[0].id//empty' 2>/dev/null || true)
if [[ -z "$ALERT_ID" || "$ALERT_ID" == "null" ]]; then
  LIST=$(curl -sS "${BASE}/api/v1/compliance/eu/trends/alerts?status=OPEN&limit=1" "${HDR[@]}")
  ALERT_ID=$(echo "$LIST" | jq -r '(.euTrendAlerts//.).items[0].id//empty' 2>/dev/null || true)
fi
if [[ -n "$ALERT_ID" && "$ALERT_ID" != "null" ]]; then
  echo "-- Ack alert ${ALERT_ID}"
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/trends/alerts/${ALERT_ID}/ack" \
    "${HDR[@]}" -H "Content-Type: application/json" \
    -d '{"note":"demo ack"}' \
    | jq '(.euTrendAlerts//.)|{status,ackedAt,wave}' 2>/dev/null || true
fi

echo "-- Digest (dry-run default)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/trends/alerts/digest" \
  "${HDR[@]}" -H "Content-Type: application/json" -d '{}' \
  | jq '(.euTrendAlerts//.)|{openCount,dryRun,wave,cue}' 2>/dev/null || true

echo "OK — Wave 177 EU trend alerts (not BI SaaS / not PagerDuty / not SIEM)"
