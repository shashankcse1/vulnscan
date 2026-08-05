#!/usr/bin/env bash
# Wave 185 — EU Trust Control Center deepen (articles + counsel + QES handoff)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 185 EU Trust Control Center → ${BASE} =="

echo "-- Sync article traceability"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/articles/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euArticles//.)|{articlesSeeded,bindingsEvaluated,wave}' 2>/dev/null || true

echo "-- Article readiness"
curl -sS "${BASE}/api/v1/compliance/eu/articles/readiness" "${HDR[@]}" \
  | jq '(.euArticles//.)|{scorePercent,articlesTotal,gapCount,scoringFormula}' 2>/dev/null || true

echo "-- Counsel pack"
curl -sS "${BASE}/api/v1/compliance/eu/counsel-pack" "${HDR[@]}" \
  | jq '(.euCounselPack//.)|{disclaimer,articleCount,wave}' 2>/dev/null || true

echo "-- QES handoff prepare"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/prepare" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '(.euQesHandoff//.)|{id,docCue,capsuleHash,wave}' 2>/dev/null || true

echo "OK — Wave 185 trust deepen (not eIDAS / not legal advice / not notified-body)"
