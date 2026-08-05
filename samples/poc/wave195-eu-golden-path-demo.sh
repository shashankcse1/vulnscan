#!/usr/bin/env bash
# Wave 191–195 — EU golden path: status → dry-run plan → live advance → week-ops digest → evaluator brief
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 195 EU golden path → ${BASE} =="

echo "-- Status (synthesized from live readiness when no run exists)"
curl -sS "${BASE}/api/v1/compliance/eu/path/status" "${HDR[@]}" \
  | jq '(.euPath//.)|{status,completedSteps,totalSteps,nextAction,scorePercent,grade}' 2>/dev/null || true

echo "-- Advance dry-run (default) — plans the next step, persists nothing"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/advance" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '(.euPath//.)|{dryRun,step,plan}' 2>/dev/null || true

echo "-- Advance live x6 — every step calls the real EU service and persists its result"
for i in 1 2 3 4 5 6; do
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/advance" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"dryRun":false}' \
    | jq '(.euPath//.)|{step,stepStatus,completedSteps,result}' 2>/dev/null || true
done

echo "-- Status after the path completes"
curl -sS "${BASE}/api/v1/compliance/eu/path/status" "${HDR[@]}" \
  | jq '(.euPath//.)|{status,currentStep,completedSteps,nextAction,steps:[.steps[]|{code,status}]}' 2>/dev/null || true

echo "-- Week-ops digest (Wave 193) — live open counts, dry-run default"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '(.euPath//.)|{dryRun,openCounts,sources,narrative}' 2>/dev/null || true

echo "-- Week-ops digest fan-out (dryRun:false)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}' \
  | jq '(.euPath//.)|{dryRun,openCounts:.openCounts.totalOpen,notify:.notify.sent}' 2>/dev/null || true

echo "-- Evaluator brief (Wave 194) — honest gaps merged with the live path"
curl -sS "${BASE}/api/v1/compliance/eu/path/evaluator-brief" "${HDR[@]}" \
  | jq '(.euPath//.)|{narrative,scorePercent,grade,completedSteps,honestGapCount,articleScore,disclaimer}' 2>/dev/null || true

echo "OK — Wave 195 EU golden path (not a GRC workflow engine / not an analyst rating / not ENISA filing SaaS)"
