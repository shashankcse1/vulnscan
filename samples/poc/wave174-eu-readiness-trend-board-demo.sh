#!/usr/bin/env bash
# Wave 174 — EU readiness historical trend board lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 174 EU readiness trend board → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/trends/readiness" "${HDR[@]}" \
  | jq '(.euTrends//.)|{canRefresh,sourceSnapshotCount,wave,cue}' 2>/dev/null || true

echo "-- Refresh (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/trends/refresh" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false,"limit":8}' \
  | jq '(.euTrends//.)|{refreshed,points,trendSnapshotId,wave,cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/trends/summary" "${HDR[@]}" \
  | jq '(.euTrends//.)|{trendSnapshots,latestSnapshotCount,wave,cue}' 2>/dev/null || true

echo "-- Export"
curl -sS "${BASE}/api/v1/compliance/eu/trends/export" "${HDR[@]}" \
  | jq '(.euTrends//.)|{export:.export.kind,wave,cue}' 2>/dev/null || true

echo "OK — Wave 174 EU readiness trend board (not BI SaaS / not GRC analytics product)"
