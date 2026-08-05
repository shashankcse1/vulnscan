#!/usr/bin/env bash
# Wave 178 — CRA public portal readiness trend cue lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 178 CRA public portal trend cue → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/cra/portal/trends/readiness" "${HDR[@]}" \
  | jq '(.portalTrendCue//.)|{cuesTotal,canSync,wave,cue}' 2>/dev/null || true

echo "-- Sync (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/portal/trends/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.portalTrendCue//.)|{trendDirection,scoreDelta,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/cra/portal/trends/summary" "${HDR[@]}" \
  | jq '(.portalTrendCue//.)|{cuesTotal,trendDirection,scoreDelta,wave,cue}' 2>/dev/null || true

echo "-- Ensure admin public portal is synced (Wave 172)"
curl -sS -X POST "${BASE}/api/v1/compliance/cra/portal/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.publicPortal//.)|{wave}' 2>/dev/null || true

echo "-- Anonymous public portal (trend fields merged)"
curl -sS "${BASE}/api/v1/public/cra/portal" \
  | jq '(.publicPortal//.)|{trendDirection,scoreDelta,sparklinePoints,wave}' 2>/dev/null || true

echo "OK — Wave 178 CRA public portal trend cue (not public dashboard SaaS / not Grafana)"
