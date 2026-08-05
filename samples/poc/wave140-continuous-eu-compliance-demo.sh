#!/usr/bin/env bash
# Wave 140 — Continuous EU compliance detect lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 140 continuous EU compliance → ${BASE} =="
echo "Hint: export VULNSCAN_CONTINUOUS_EU=true (optional VULNSCAN_CONTINUOUS_EU_MS=43200000)"

echo "-- Continuous status"
curl -sS "${BASE}/api/v1/compliance/eu/continuous/status" "${HDR[@]}" \
  | jq '(.euContinuous//.)|{armed,cue,lastRun:(.lastRun//{}|{ok,scorePercent,grade})}' 2>/dev/null || true

echo "-- CNAPP continuous status (euArmed chip)"
curl -sS "${BASE}/api/v1/cnapp/continuous/status" "${HDR[@]}" \
  | jq '{euArmed, eu:(.eu//{}|{armed}), envEu:(.envVars.VULNSCAN_CONTINUOUS_EU//{})}' 2>/dev/null || true

echo "-- Dry-run detect"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/continuous/run" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true}' \
  | jq '(.euContinuous//.)|{ok,dryRun,scorePercent,grade,modulesTouched,cue}' 2>/dev/null || true

echo "-- Live detect"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/continuous/run" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '(.euContinuous//.)|{ok,dryRun,runId,snapshotId,scorePercent,grade,modulesTouched}' 2>/dev/null || true

echo "-- Recent runs"
curl -sS "${BASE}/api/v1/compliance/eu/continuous/runs?limit=5" "${HDR[@]}" \
  | jq '(.euContinuous//.)|{count,items:(.items//[])|map({mode,dryRun,scorePercent,grade,createdAt})}' 2>/dev/null || true

echo "-- Readiness still ok"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,gapCount,cue}' 2>/dev/null || true

echo "OK — Wave 140 continuous EU compliance detect lite (not GRC automation SaaS / not CCM product parity)"
echo "UI: Settings → EU continuous detect · Schedules → EU continuous armed chip"
