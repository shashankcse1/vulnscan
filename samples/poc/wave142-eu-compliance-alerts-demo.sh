#!/usr/bin/env bash
# Wave 142 — EU compliance grade-drop alerts / digest lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 142 EU compliance alerts → ${BASE} =="

echo "-- Seed EU readiness snapshot (pull-mapped)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euCompliance//.)|{readiness:(.readiness//{}|{scorePercent,grade}),snapshot:(.snapshot//{}|{id,persisted})}' 2>/dev/null || true

echo "-- Alerts readiness"
curl -sS "${BASE}/api/v1/compliance/eu/alerts/readiness" "${HDR[@]}" \
  | jq '(.euAlerts//.)|{snapshotCount,canEvaluate,openAlerts,scoreDropThreshold,cue}' 2>/dev/null || true

echo "-- Evaluate (forceSeedSnapshots — compare grade/score drop)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/alerts/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeedSnapshots":true,"dryRun":false}' \
  | jq '(.euAlerts//.)|{evaluated,alertsCreated,previousGrade,currentGrade,previousScore,currentScore,items:(.items//[])|map({alertType,status,detail})}' 2>/dev/null || true

echo "-- Summary + list open"
curl -sS "${BASE}/api/v1/compliance/eu/alerts/summary" "${HDR[@]}" \
  | jq '(.euAlerts//.)|{total,open,gradeDrop,scoreDrop,moduleGap,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/alerts?status=OPEN&limit=5" "${HDR[@]}" \
  | jq '(.euAlerts//.)|{count,items:(.items//[])|map({alertType,previousGrade,currentGrade,status})}' 2>/dev/null || true

echo "-- Digest dry-run (default)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/alerts/digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '(.euAlerts//.)|{dryRun,openCount,digest:(.digest//{}|{subject,openCount}),notify:(.notify//{}|{dryRun,available,wouldFanOut})}' 2>/dev/null || true

echo "-- Sync lab alerts (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euAlerts//.)|{mode,seeded,cue}' 2>/dev/null || true

echo "OK — Wave 142 EU compliance grade-drop alerts lite (not PagerDuty enterprise SaaS / not full SIEM alerting product)"
echo "UI: Settings → Evaluate EU grade alerts / EU alerts digest"
