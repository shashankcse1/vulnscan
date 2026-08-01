#!/usr/bin/env bash
# Wave 58 — quality gate history + baseline drift alerts (Sonar-style)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

APP_ID="${APP_ID:-}"
SCAN_ID="${SCAN_ID:-}"
BASELINE_SCAN_ID="${BASELINE_SCAN_ID:-${SCAN_ID}}"

echo "== Wave 58 gate history + baseline drift → ${BASE} =="

if [[ -z "$APP_ID" ]]; then
  APP_ID=$(curl -sS "${BASE}/api/v1/applications" "${HDR[@]}" \
    | jq -r '.[0].id // empty' 2>/dev/null || true)
fi
if [[ -z "$SCAN_ID" ]]; then
  SCAN_ID=$(curl -sS "${BASE}/api/v1/scans" "${HDR[@]}" \
    | jq -r '[.[] | select(.status=="COMPLETED")][0].id // empty' 2>/dev/null || true)
fi

if [[ -z "$APP_ID" || -z "$SCAN_ID" ]]; then
  echo "Need APP_ID and SCAN_ID (or at least one app + completed scan on ${BASE})"
  echo "Example: APP_ID=… SCAN_ID=… ./samples/poc/wave58-gate-history-drift-demo.sh"
  exit 1
fi

echo "-- Record gate evaluation (app=${APP_ID} scan=${SCAN_ID})"
curl -sS -X POST "${BASE}/api/v1/scans/${SCAN_ID}/gate/evaluations" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"policy\":\"release\",\"applicationId\":\"${APP_ID}\"}" \
  | jq '{id,passed,policy,violationCount,applicationId,cue}' 2>/dev/null || true

echo "-- App gate history / summary"
curl -sS "${BASE}/api/v1/applications/${APP_ID}/gate-history?limit=10" "${HDR[@]}" \
  | jq '{count:(.evaluations|length),summary,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/applications/${APP_ID}/gate-history/summary" "${HDR[@]}" \
  | jq '{total,passed,failed,passRate,passStreak,cue}' 2>/dev/null || true

echo "-- Lock baseline (from BASELINE_SCAN_ID=${BASELINE_SCAN_ID}) if none"
BASELINES=$(curl -sS "${BASE}/api/v1/applications/${APP_ID}/baselines" "${HDR[@]}" || echo '[]')
BC=$(echo "$BASELINES" | jq 'length' 2>/dev/null || echo 0)
if [[ "${BC:-0}" -eq 0 ]]; then
  curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/baselines" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"scanId\":\"${BASELINE_SCAN_ID}\",\"name\":\"wave58-demo\"}" \
    | jq '{id,name,findingCount,cue}' 2>/dev/null || true
fi

echo "-- Drift alert config + check (dry-run)"
curl -sS -X PUT "${BASE}/api/v1/applications/${APP_ID}/baseline-drift/alerts" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"enabled":true,"maxNew":0,"maxRegressed":0}' \
  | jq '{id,enabled,maxNew,maxRegressed,cue}' 2>/dev/null || true

curl -sS "${BASE}/api/v1/applications/${APP_ID}/baseline-drift?scanId=${SCAN_ID}" "${HDR[@]}" \
  | jq '{new,fixed,regressed,passed,baselineId,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/baseline-drift/check" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"scanId\":\"${SCAN_ID}\",\"dryRun\":true}" \
  | jq '{status,breached,new,regressed,dryRun,notify,cue}' 2>/dev/null || true

curl -sS "${BASE}/api/v1/applications/${APP_ID}/baseline-drift/summary" "${HDR[@]}" \
  | jq '{baselineCount,latestBaseline,alert:{configured,lastStatus,maxNew,maxRegressed},cue}' 2>/dev/null || true

echo "OK — Wave 58 gate history + baseline drift (not full SonarQube Quality Gate history SaaS)"
