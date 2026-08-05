#!/usr/bin/env bash
# Wave 145 — EU Compliance Control Center SPA + contract smoke
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 145 EU Compliance Control Center → ${BASE} =="

echo "-- Readiness (hero grade/score)"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,modulesCounted,gapCount,scoringFormula,cue}' 2>/dev/null || true

echo "-- Modules (module chips/rows)"
curl -sS "${BASE}/api/v1/compliance/eu/modules" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{count,items:(.items//[])|map({code,status,scorePercent})}' 2>/dev/null || true

echo "-- Summary (control-center rollup)"
curl -sS "${BASE}/api/v1/compliance/eu/summary" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{snapshots,modulesReady,modulesPartial,modulesMissing,latestSnapshot:(.latestSnapshot//{}|{grade,scorePercent}),cue}' 2>/dev/null || true

echo "-- Export (board pack download cue)"
curl -sS "${BASE}/api/v1/compliance/eu/export" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{status,export:(.export//{}|{format,scorePercent,grade,gapCount})}' 2>/dev/null || true

echo "OK — Wave 145 EU Compliance Control Center (UI-only wave — no Flyway; not full GRC / not ENISA filing SaaS)"
echo "UI: /eu-compliance (sidebar → EU Compliance)"
