#!/usr/bin/env bash
# Wave 56 — Engagement program: create, transition, checklist, metrics, close, reopen
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 56 engagement program → ${BASE} =="

APP_ID="${APP_ID:-}"
if [[ -z "${APP_ID}" ]]; then
  APP_ID=$(curl -sS "${BASE}/api/v1/portfolio" "${HDR[@]}" | jq -r '.projects[0].id // empty' 2>/dev/null || true)
fi

echo "-- Create engagement"
CREATE_BODY='{"title":"Wave56 program engagement"}'
if [[ -n "${APP_ID}" && "${APP_ID}" != "null" ]]; then
  CREATE_BODY=$(jq -n --arg a "$APP_ID" '{title:"Wave56 program engagement",applicationId:$a}')
fi
ENG=$(curl -sS -X POST "${BASE}/api/v1/engagements" "${HDR[@]}" -H 'Content-Type: application/json' -d "${CREATE_BODY}")
ENG_ID=$(echo "$ENG" | jq -r '.id // empty')
echo "$ENG" | jq '{id,title,status,checklist:(.checklist|length),cue}' 2>/dev/null || true
if [[ -z "${ENG_ID}" || "${ENG_ID}" == "null" ]]; then
  echo "Failed to create engagement"
  exit 1
fi

echo "-- Transition IN_PROGRESS"
curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/transition" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"status":"IN_PROGRESS"}' | jq '{id,status,startedAt,cue}' 2>/dev/null || true

echo "-- Checklist"
CL=$(curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/checklist" "${HDR[@]}")
echo "$CL" | jq '{count,items:[.items[]?|{id,title,status}]}' 2>/dev/null || true
ITEM=$(echo "$CL" | jq -r '.items[0].id // empty')
if [[ -n "${ITEM}" ]]; then
  echo "-- Complete first checklist item"
  curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/checklist/${ITEM}/complete" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' | jq '{title,status,completedBy,cue}' 2>/dev/null || true
fi

echo "-- Metrics"
curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/metrics" "${HDR[@]}" \
  | jq '{status,grade,open,fixed,checklistDone,checklistTotal,checklistProgressPct,remediationPct,cue}' 2>/dev/null || true

echo "-- Close"
curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/transition" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"status":"CLOSED","closureReason":"Demo complete"}' \
  | jq '{status,closedAt,closureReason,cue}' 2>/dev/null || true

echo "-- Reopen"
curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/reopen" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"note":"follow-up"}' | jq '{status,reopened,cue}' 2>/dev/null || true

echo "OK — Wave 56 engagement program (not full DefectDojo SaaS)"
