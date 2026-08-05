#!/usr/bin/env bash
# Wave 148 — EU grade-alert → evidence capsule seal bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 148 EU alert-capsule bridge → ${BASE} =="

echo "-- Bridge readiness"
curl -sS "${BASE}/api/v1/compliance/eu/alert-capsules/readiness" "${HDR[@]}" \
  | jq '(.alertCapsule//.)|{keysActive,openAlerts,linkCount,canSeal,gaps,cue}' 2>/dev/null || true

echo "-- Evaluate EU alerts (forceSeedSnapshots)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/alerts/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeedSnapshots":true,"dryRun":false}' \
  | jq '(.euAlerts//.)|{evaluated,alertsCreated,previousGrade,currentGrade,items:(.items//[])|map({alertType,status})}' 2>/dev/null || true

echo "-- Seal alert capsule (latest OPEN GRADE_DROP/SCORE_DROP)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/alert-capsules/seal" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '(.alertCapsule//.)|{sealed,alertType,capsuleType,payloadHash,link:(.link//{}|{status,alertId,capsuleId,detail})}' 2>/dev/null || true

echo "-- Links + summary"
curl -sS "${BASE}/api/v1/compliance/eu/alert-capsules/links?limit=5" "${HDR[@]}" \
  | jq '(.alertCapsule//.)|{count,items:(.items//[])|map({alertId,capsuleId,status,detail})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/alert-capsules/summary" "${HDR[@]}" \
  | jq '(.alertCapsule//.)|{total,linked,failed,wave,cue}' 2>/dev/null || true

echo "-- Sync bridge (forceSeed — seed alerts + seal + link)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/alert-capsules/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.alertCapsule//.)|{mode,alertsCreated,sealed,cue}' 2>/dev/null || true

echo "OK — Wave 148 EU alert-capsule seal bridge lite (not SIEM playbook SaaS / not SOAR / not eIDAS)"
echo "UI: Settings → Seal alert capsule / Sync alert-capsule bridge"
