#!/usr/bin/env bash
# Wave 176 — EU SLA board alert → evidence capsule seal bridge lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 176 EU SLA board alert-capsule bridge → ${BASE} =="

echo "-- Readiness"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/capsules/readiness" "${HDR[@]}" \
  | jq '(.euSlaCapsule//.)|{canSeal,openAlerts,wave,cue}' 2>/dev/null || true

echo "-- Evaluate SLA board alerts (forceSeed, Wave 171)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/alerts/evaluate" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euSlaAlerts//.)|{alertsCreated,wave}' 2>/dev/null || true

echo "-- Seal capsule for a sealable OPEN alert"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/capsules/seal" \
  "${HDR[@]}" -H "Content-Type: application/json" -d '{"dryRun":false}' \
  | jq '(.euSlaCapsule//.)|{sealed,alertType,wave,cue}' 2>/dev/null || true

echo "-- Links"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/capsules/links" "${HDR[@]}" \
  | jq '(.euSlaCapsule//.)|{count,wave}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/capsules/summary" "${HDR[@]}" \
  | jq '(.euSlaCapsule//.)|{linked,failed,wave,cue}' 2>/dev/null || true

echo "-- Sync (forceSeed evaluate + seal)"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/sla-board/capsules/sync" \
  "${HDR[@]}" -H "Content-Type: application/json" \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '(.euSlaCapsule//.)|{alertsCreated,sealed,wave,cue}' 2>/dev/null || true

echo "OK — Wave 176 EU SLA board alert-capsule bridge (not SOAR / not eIDAS / not SIEM)"
