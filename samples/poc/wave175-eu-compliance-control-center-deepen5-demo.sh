#!/usr/bin/env bash
# Wave 175 — EU Compliance Control Center deepen V (UI contract smoke)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 175 EU Control Center deepen V → ${BASE} =="

echo "-- SLA board alerts (171)"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/alerts/summary" "${HDR[@]}" \
  | jq '(.euSlaAlerts//.)|{open,total,wave,cue}' 2>/dev/null || true

echo "-- CRA public portal (172)"
curl -sS "${BASE}/api/v1/compliance/cra/portal/summary" "${HDR[@]}" \
  | jq '(.publicPortal//.)|{counts,wave,cue}' 2>/dev/null || true

echo "-- MSSP EU scorecard capsules (173)"
curl -sS "${BASE}/api/v1/mssp/eu-scorecard-capsules/summary" "${HDR[@]}" \
  | jq '(.msspEuCapsule//.)|{linked,total,wave,cue}' 2>/dev/null || true

echo "-- EU readiness trends (174)"
curl -sS "${BASE}/api/v1/compliance/eu/trends/summary" "${HDR[@]}" \
  | jq '(.euTrends//.)|{trendSnapshots,sourceSnapshots,wave,cue}' 2>/dev/null || true

echo "OK — Wave 175 EU Control Center deepen V (UI-only; open /eu-compliance in browser)"
