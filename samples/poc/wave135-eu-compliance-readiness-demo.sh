#!/usr/bin/env bash
# Wave 135 — Unified EU compliance readiness control plane lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 135 EU compliance readiness → ${BASE} =="

echo "-- Sync EU modules (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euCompliance//.)|{mode,modulesSynced,cue}' 2>/dev/null || true

echo "-- Readiness + modules"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,modulesCounted,gapCount,scoringFormula,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/modules" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{count,items:(.items//[])|map({code,status,scorePercent})}' 2>/dev/null || true

echo "-- Snapshot + export"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/snapshot" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '(.euCompliance//.)|{id,scorePercent,grade,persisted,source}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/export" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{status,export:(.export//{}|{format,scorePercent,grade,gapCount,recommendations:(.recommendations//[])|length})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/summary" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{snapshots,modulesReady,modulesPartial,modulesMissing,cue}' 2>/dev/null || true

echo "OK — Wave 135 EU compliance readiness lite (not full GRC suite / not notified-body certification / not ESMA/ENISA filing SaaS)"
echo "UI: Settings → EU compliance readiness / EU snapshot export"
