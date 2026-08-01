#!/usr/bin/env bash
# Wave 34 — OSS CI leadership: baselines, rich diff, comments, notification channels
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 34 OSS CI → ${BASE} =="

echo "-- Two CODE scans for rich diff"
A=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}/samples/vulnerable-app\",\"wait\":true}")
AID=$(echo "$A" | jq -r '.id // empty')
B=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}/samples/vulnerable-app\",\"wait\":true}")
BID=$(echo "$B" | jq -r '.id // empty')
echo "scanA=$AID scanB=$BID"
if [[ -n "${AID}" && -n "${BID}" ]]; then
  curl -sS "${BASE}/api/v1/scans/${BID}/diff?against=${AID}" "${HDR[@]}" \
    | jq '{new,fixed,existing,regressed,cue}' 2>/dev/null || true
fi

echo "-- Application + baseline lock"
APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"name":"wave34-ci","owners":"appsec","criticality":1}')
APP_ID=$(echo "$APP" | jq -r '.id // empty')
if [[ -n "${APP_ID}" && -n "${AID}" ]]; then
  BL=$(curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/baselines" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"scanId\":\"${AID}\",\"name\":\"main\"}")
  BL_ID=$(echo "$BL" | jq -r '.id // empty')
  echo "$BL" | jq '{id,name,findingCount,cue}' 2>/dev/null || true
  if [[ -n "${BL_ID}" && -n "${BID}" ]]; then
    curl -sS "${BASE}/api/v1/baselines/${BL_ID}/compare?scanId=${BID}" "${HDR[@]}" \
      | jq '{new,fixed,regressed,passed,cue}' 2>/dev/null || true
  fi
fi

echo "-- Notification channel + weekly digest"
curl -sS -X POST "${BASE}/api/v1/notification-channels" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"wave34-slack","type":"slack","url":"https://hooks.example/services/demo","events":"digest.weekly,scan.completed"}' \
  | jq '{id,name,type,url,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/digests/run?kind=weekly" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"title":"Wave34 weekly"}' \
  | jq '{event,sent,failed,cue}' 2>/dev/null || true

FID=$(curl -sS "${BASE}/api/v1/findings?limit=1" "${HDR[@]}" | jq -r '.[0].id // empty' 2>/dev/null || true)
if [[ -n "${FID}" && "${FID}" != "null" ]]; then
  echo "-- Finding comment + activity"
  curl -sS -X POST "${BASE}/api/v1/findings/${FID}/comments" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"body":"Wave34 triage note"}' \
    | jq '{id,author,body}' 2>/dev/null || true
  curl -sS "${BASE}/api/v1/findings/${FID}/activity" "${HDR[@]}" \
    | jq '{findingId,activity:(.activity|length),cue}' 2>/dev/null || true
fi

echo "OK — Wave 34 OSS CI leadership"
