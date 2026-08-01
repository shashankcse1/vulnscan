#!/usr/bin/env bash
# Wave 41 — watchlists + schedule PUT / run-now
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 41 watch & schedule ops → ${BASE} =="

echo "-- Create schedule + PUT enable + run-now"
SID=$(curl -sS -X POST "${BASE}/api/v1/schedules" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"cron":"0 0 2 * * *","targetType":"SECRETS","target":".","options":{}}' | jq -r '.id')
echo "scheduleId=$SID"
curl -sS -X PUT "${BASE}/api/v1/schedules/${SID}" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"enabled":true,"cron":"0 15 2 * * *"}' | jq '{id,cron,enabled,lastRunAt}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/schedules/${SID}/run-now" "${HDR[@]}" -H 'Content-Type: application/json' -d '{}' \
  | jq '{scheduleId,scanId,lastRunAt,cue}' 2>/dev/null || true

echo "-- Watchlists + matches"
curl -sS -X POST "${BASE}/api/v1/watchlists" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"kind":"CVE","value":"CVE-2024","note":"demo watch"}' | jq '{id,kind,value}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/watchlists" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"kind":"PACKAGE","value":"log4j"}' | jq '{id,kind,value}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/watchlists" "${HDR[@]}" | jq '{count,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/watchlists/matches" "${HDR[@]}" | jq '{watchCount,matchCount,cue}' 2>/dev/null || true

echo "OK — Wave 41 watch & schedule ops"
