#!/usr/bin/env bash
# Wave 171 — EU SLA board → alerts/digest bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 171 EU SLA board alerts → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/alerts/readiness" "${HDR[@]}" \
  | jq '(.euSlaAlerts//.)|{canEvaluate,openAlerts,wave,cue}' 2>/dev/null || true

echo "-- Evaluate (forceSeed)"
EVAL=$(curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/alerts/evaluate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}')
echo "$EVAL" | jq '(.euSlaAlerts//.)|{evaluated,alertsCreated,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/alerts/summary" "${HDR[@]}" \
  | jq '(.euSlaAlerts//.)|{total,open,openCountRise,criticalSla,intakeAbuse,wave,cue}' 2>/dev/null || true

ALERT_ID=$(echo "$EVAL" | jq -r '(.euSlaAlerts//.items[0].id)//empty' 2>/dev/null || true)
if [[ -z "$ALERT_ID" || "$ALERT_ID" == "null" ]]; then
  LIST=$(curl -sS "${BASE}/api/v1/compliance/eu/sla-board/alerts?status=OPEN&limit=1" "${HDR[@]}")
  ALERT_ID=$(echo "$LIST" | jq -r '(.euSlaAlerts//.items[0].id)//empty' 2>/dev/null || true)
fi
if [[ -n "$ALERT_ID" && "$ALERT_ID" != "null" ]]; then
  echo "-- Ack alert ${ALERT_ID}"
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/alerts/${ALERT_ID}/ack" \
    "${HDR[@]}" -H "Content-Type: application/json" \
    -d '{"note":"demo ack"}' \
    | jq '(.euSlaAlerts//.)|{status,ackedAt,wave}' 2>/dev/null || true
fi

echo "-- Digest (dry-run default)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/alerts/digest" \
  "${HDR[@]}" -H "Content-Type: application/json" -d '{}' \
  | jq '(.euSlaAlerts//.)|{openCount,dryRun,wave,cue}' 2>/dev/null || true

echo "OK — Wave 171 EU SLA board alerts (not PagerDuty SaaS / not SIEM)"
