#!/usr/bin/env bash
# Wave 138 — NIS2 Art.23 incident notification workflow lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 138 NIS2 incident notification → ${BASE} =="

echo "-- Sync NIS2 incidents (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/incidents/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.nis2.upserted//.upserted),mode:(.nis2.mode//.mode),cue:(.nis2.cue//.cue)}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/nis2/incidents/summary" "${HDR[@]}" \
  | jq '{total:(.nis2.total//.total),open:(.nis2.open//.open),overdueEarlyWarning:(.nis2.overdueEarlyWarning//.overdueEarlyWarning),overdueNotification:(.nis2.overdueNotification//.overdueNotification),wave:(.nis2.wave//.wave)}' 2>/dev/null || true

INCIDENT_ID=$(curl -sS "${BASE}/api/v1/compliance/nis2/incidents?status=DETECTED&limit=1" "${HDR[@]}" \
  | jq -r '(.nis2.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${INCIDENT_ID:-}" ]]; then
  echo "-- Transition DETECTED → EARLY_WARNING"
  curl -sS -X POST "${BASE}/api/v1/compliance/nis2/incidents/${INCIDENT_ID}/transition" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"toStatus":"EARLY_WARNING","note":"Lab early warning sent"}' \
    | jq '{transitioned:(.nis2.transitioned//.transitioned),toStatus:(.nis2.toStatus//.toStatus)}' 2>/dev/null || true

  echo "-- Timeline"
  curl -sS "${BASE}/api/v1/compliance/nis2/incidents/${INCIDENT_ID}/timeline" "${HDR[@]}" \
    | jq '{status:(.nis2.status//.status),events:(.nis2.events//.events//[])|map({eventType,detail})}' 2>/dev/null || true
fi

echo "-- Evaluate SLA"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/incidents/evaluate-sla" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '{evaluated:(.nis2.evaluated//.evaluated),earlyWarningOverdue:(.nis2.earlyWarningOverdue//.earlyWarningOverdue),notificationOverdue:(.nis2.notificationOverdue//.notificationOverdue)}' 2>/dev/null || true

echo "-- Policy"
curl -sS "${BASE}/api/v1/compliance/nis2/policy" "${HDR[@]}" \
  | jq '{earlyWarningHours:(.nis2.earlyWarningHours//.earlyWarningHours),notificationHours:(.nis2.notificationHours//.notificationHours),framework:(.nis2.framework//.framework)}' 2>/dev/null || true

echo "-- Pull-mapped + readiness"
curl -sS -X POST "${BASE}/api/v1/compliance/nis2/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{readiness:(.nis2.readiness//.readiness//{}|{scorePercent,gapsCount})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/nis2/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.nis2.scorePercent//.scorePercent),openIncidents:(.nis2.openIncidents//.openIncidents),gapsCount:(.nis2.gapsCount//.gapsCount),cue:(.nis2.cue//.cue)}' 2>/dev/null || true

echo "OK — Wave 138 NIS2 incident notification lite (not national CSIRT portal SaaS / not full IR platform / not ServiceNow SecOps)"
echo "UI: Settings → Sync NIS2 incidents / NIS2 SLA evaluate"
