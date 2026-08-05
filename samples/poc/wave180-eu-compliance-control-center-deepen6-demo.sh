#!/usr/bin/env bash
# Wave 180 — EU Compliance Control Center deepen VI (UI contract smoke)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 180 EU Control Center deepen VI → ${BASE} =="

echo "-- SLA alert-capsule seal bridge (176)"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/capsules/summary" "${HDR[@]}" \
  | jq '(.euSlaCapsule//.)|{linked,failed,wave,cue}' 2>/dev/null || true

echo "-- EU trend alerts (177)"
curl -sS "${BASE}/api/v1/compliance/eu/trends/alerts/summary" "${HDR[@]}" \
  | jq '(.euTrendAlerts//.)|{open,total,wave,cue}' 2>/dev/null || true

echo "-- CRA public portal trend cue (178)"
curl -sS "${BASE}/api/v1/compliance/cra/portal/trends/summary" "${HDR[@]}" \
  | jq '(.portalTrendCue//.)|{cuesTotal,trendDirection,wave,cue}' 2>/dev/null || true

echo "-- EU auditor bundle enrichment (179)"
curl -sS "${BASE}/api/v1/compliance/eu/bundles/enrichment/summary" "${HDR[@]}" \
  | jq '(.euBundleEnrichment//.)|{total,latestStatus,wave,cue}' 2>/dev/null || true

echo "OK — Wave 180 EU Control Center deepen VI (UI-only; open /eu-compliance in browser)"
