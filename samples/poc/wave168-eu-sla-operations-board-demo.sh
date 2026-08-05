#!/usr/bin/env bash
# Wave 168 — continuous EU SLA operations board lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 168 EU SLA operations board → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/readiness" "${HDR[@]}" \
  | jq '(.euSlaBoard//.)|{scoreCue,totalOpen,gapCount,wave,cue}' 2>/dev/null || true

echo "-- Refresh board"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/refresh" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euSlaBoard//.)|{scoreCue,openCounts,snapshotId,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/summary" "${HDR[@]}" \
  | jq '(.euSlaBoard//.)|{snapshots,latestScoreCue,wave,cue}' 2>/dev/null || true

echo "OK — Wave 168 EU SLA operations board (not GRC CCM SaaS / not PagerDuty enterprise)"
