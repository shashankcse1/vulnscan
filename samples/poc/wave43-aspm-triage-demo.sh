#!/usr/bin/env bash
# Wave 43 — ASPM triage: bulk reopen, risk explain, assign-rule templates
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 43 ASPM triage → ${BASE} =="

echo "-- Assign-rule templates"
curl -sS "${BASE}/api/v1/policies/assign-rules/templates" "${HDR[@]}" \
  | jq '{count,ids:[.templates[].id],cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/policies/assign-rules/templates/kev-security" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"assignee":"security-oncall"}' \
  | jq '{id,name,assignee,templateId,cue}' 2>/dev/null || true

FID=$(curl -sS "${BASE}/api/v1/findings?limit=1&envelope=true" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)
if [[ -z "${FID:-}" ]]; then
  FID=$(curl -sS "${BASE}/api/v1/findings?limit=1" "${HDR[@]}" | jq -r 'if type=="array" then .[0].id else empty end' 2>/dev/null || true)
fi

if [[ -n "${FID:-}" ]]; then
  echo "-- Risk explain for $FID"
  curl -sS "${BASE}/api/v1/findings/${FID}/risk-explain" "${HDR[@]}" \
    | jq '{findingId,storedRiskScore,recomputedRiskScore,factors:[.factors[].name],cue}' 2>/dev/null || true
  echo "-- Bulk reopen (idempotent if already OPEN)"
  curl -sS -X POST "${BASE}/api/v1/findings/bulk-reopen" "${HDR[@]}" -H 'Content-Type: application/json' \
    -d "{\"ids\":[\"${FID}\"],\"clearAssignee\":false}" \
    | jq '{updated,skipped,status,cue}' 2>/dev/null || true
else
  echo "(no findings yet — run a scan first for risk-explain / reopen demo)"
fi

echo "OK — Wave 43 ASPM triage"
