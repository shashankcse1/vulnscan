#!/usr/bin/env bash
# Wave 48 — Remediation closure lite: engagement health/retest, campaign SLA/notify
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 48 remediation closure → ${BASE} =="

echo "-- List engagements"
ENG=$(curl -sS "${BASE}/api/v1/engagements" "${HDR[@]}" | jq -r '.[0].id // empty' 2>/dev/null || true)
if [[ -z "${ENG}" ]]; then
  echo "Creating demo engagement…"
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" -H 'Content-Type: application/json' \
    -d '{"name":"closure-demo","version":"1.0"}' | jq -r '.id // empty' 2>/dev/null || true)
  ENG=$(curl -sS -X POST "${BASE}/api/v1/engagements" "${HDR[@]}" -H 'Content-Type: application/json' \
    -d "{\"title\":\"Closure demo\",\"applicationId\":\"${APP:-}\"}" | jq -r '.id')
fi
echo "engagementId=$ENG"

echo "-- Engagement health"
curl -sS "${BASE}/api/v1/engagements/${ENG}/health" "${HDR[@]}" \
  | jq '{id,grade,open,slaBreached,unassigned,staleOpen,tests,endpoints,cue}' 2>/dev/null || true

echo "-- Campaign SLA"
curl -sS "${BASE}/api/v1/campaigns/${ENG}/sla" "${HDR[@]}" \
  | jq '{campaignId,openFindings,slaBreached,dueSoon,risk,ticketKey,cue}' 2>/dev/null || true

echo "-- Campaign notify (dry-run)"
curl -sS -X POST "${BASE}/api/v1/campaigns/${ENG}/notify" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '{dryRun,sent,digest:{title,slaBreached,dueSoon,risk},cue}' 2>/dev/null || true

echo "-- Engagement retest"
curl -sS -X POST "${BASE}/api/v1/engagements/${ENG}/retest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{retested,cleared,stillOpen,errors,cue}' 2>/dev/null || true

echo "OK — Wave 48 remediation closure (not full DefectDojo SaaS)"
