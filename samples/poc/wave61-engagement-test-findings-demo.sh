#!/usr/bin/env bash
# Wave 61 — DefectDojo Test↔Finding binding + engagement notes
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

ENG_ID="${ENG_ID:-}"
SCAN_ID="${SCAN_ID:-}"
APP_ID="${APP_ID:-}"

echo "== Wave 61 engagement Test↔Finding + notes → ${BASE} =="

if [[ -z "$ENG_ID" ]]; then
  ENG_ID=$(curl -sS "${BASE}/api/v1/engagements" "${HDR[@]}" \
    | jq -r '.[0].id // empty' 2>/dev/null || true)
fi
if [[ -z "$SCAN_ID" ]]; then
  SCAN_ID=$(curl -sS "${BASE}/api/v1/scans" "${HDR[@]}" \
    | jq -r '[.[] | select(.status=="COMPLETED")][0].id // empty' 2>/dev/null || true)
fi
if [[ -z "$APP_ID" ]]; then
  APP_ID=$(curl -sS "${BASE}/api/v1/applications" "${HDR[@]}" \
    | jq -r '.[0].id // empty' 2>/dev/null || true)
fi

if [[ -z "$ENG_ID" && -n "$APP_ID" ]]; then
  ENG_ID=$(curl -sS -X POST "${BASE}/api/v1/engagements" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"title\":\"Wave61 demo\",\"applicationId\":\"${APP_ID}\"}" \
    | jq -r '.id // empty')
fi

if [[ -z "$ENG_ID" ]]; then
  echo "Need ENG_ID or APP_ID to create engagement"
  exit 1
fi

echo "-- Add Test (scan=${SCAN_ID:-none})"
TEST_BODY='{"name":"Wave61 SAST test","testType":"CODE","tool":"vulnscan"}'
if [[ -n "$SCAN_ID" ]]; then
  TEST_BODY=$(jq -n --arg s "$SCAN_ID" '{name:"Wave61 SAST test",testType:"CODE",tool:"vulnscan",scanId:$s}')
fi
TEST=$(curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/tests" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d "$TEST_BODY")
echo "$TEST" | jq '{id,name,scanId,findingCount,cue}' 2>/dev/null || true
TEST_ID=$(echo "$TEST" | jq -r '.id // empty')

if [[ -n "$TEST_ID" && -n "$SCAN_ID" ]]; then
  echo "-- Import findings from scan"
  curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/tests/${TEST_ID}/import-from-scan" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"scanId\":\"${SCAN_ID}\",\"limit\":50}" \
    | jq '{bound,importedCandidates,totalBound,cue}' 2>/dev/null || true

  echo "-- List test findings"
  curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/tests/${TEST_ID}/findings?limit=20" "${HDR[@]}" \
    | jq '{count,totalBound,sample:(.findings[0]//null),cue}' 2>/dev/null || true
fi

echo "-- Engagement notes"
curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/notes" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"body":"Wave 61 demo note — triage started"}' \
  | jq '{id,author,body,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/notes?limit=10" "${HDR[@]}" \
  | jq '{count,total,cue}' 2>/dev/null || true

echo "-- Tree + detail"
curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/tree" "${HDR[@]}" \
  | jq '{title,tests:(.tests|length),testFindingBindings,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/engagements/${ENG_ID}" "${HDR[@]}" \
  | jq '{title,findingCount,noteCount,tests:(.tests|length),cue}' 2>/dev/null || true

echo "OK — Wave 61 Test↔Finding + notes (not full DefectDojo SaaS)"
