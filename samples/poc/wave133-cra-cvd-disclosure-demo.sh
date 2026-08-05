#!/usr/bin/env bash
# Wave 133 — CRA coordinated vulnerability disclosure (CVD) workflow lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 133 CRA CVD disclosure → ${BASE} =="

echo "-- Sync CVD cases (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/compliance/cvd/cases/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted:(.cvd.upserted//.upserted),mode:(.cvd.mode//.mode),cue:(.cvd.cue//.cue)}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/compliance/cvd/cases/summary" "${HDR[@]}" \
  | jq '{total:(.cvd.total//.total),open:(.cvd.open//.open),overdueTriage:(.cvd.overdueTriage//.overdueTriage),overdueFix:(.cvd.overdueFix//.overdueFix),wave:(.cvd.wave//.wave)}' 2>/dev/null || true

CASE_ID=$(curl -sS "${BASE}/api/v1/compliance/cvd/cases?status=RECEIVED&limit=1" "${HDR[@]}" \
  | jq -r '(.cvd.items//.items//[])[0].id // empty' 2>/dev/null || true)

if [[ -n "${CASE_ID:-}" ]]; then
  echo "-- Transition RECEIVED → TRIAGED"
  curl -sS -X POST "${BASE}/api/v1/compliance/cvd/cases/${CASE_ID}/transition" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"toStatus":"TRIAGED","note":"Lab triage complete"}' \
    | jq '{transitioned:(.cvd.transitioned//.transitioned),toStatus:(.cvd.toStatus//.toStatus)}' 2>/dev/null || true

  echo "-- Timeline"
  curl -sS "${BASE}/api/v1/compliance/cvd/cases/${CASE_ID}/timeline" "${HDR[@]}" \
    | jq '{status:(.cvd.status//.status),events:(.cvd.events//.events//[])|map({eventType,detail})}' 2>/dev/null || true
fi

echo "-- Evaluate SLA"
curl -sS -X POST "${BASE}/api/v1/compliance/cvd/cases/evaluate-sla" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '{evaluated:(.cvd.evaluated//.evaluated),triageOverdue:(.cvd.triageOverdue//.triageOverdue),fixOverdue:(.cvd.fixOverdue//.fixOverdue)}' 2>/dev/null || true

echo "-- Policy"
curl -sS "${BASE}/api/v1/compliance/cvd/policy" "${HDR[@]}" \
  | jq '{acknowledgeHours:(.cvd.acknowledgeHours//.acknowledgeHours),criticalFixHours:(.cvd.criticalFixHours//.criticalFixHours),framework:(.cvd.framework//.framework)}' 2>/dev/null || true

echo "-- Pull-mapped + readiness"
curl -sS -X POST "${BASE}/api/v1/compliance/cvd/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"csafDryRun":true}' \
  | jq '{linked:(.cvd.linked//.linked),readiness:(.cvd.readiness//.readiness//{}|{scorePercent,gapsCount})}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/compliance/cvd/readiness" "${HDR[@]}" \
  | jq '{scorePercent:(.cvd.scorePercent//.scorePercent),openCases:(.cvd.openCases//.openCases),gapsCount:(.cvd.gapsCount//.gapsCount),cue:(.cvd.cue//.cue)}' 2>/dev/null || true

echo "OK — Wave 133 CRA CVD disclosure lite (not ENISA/CSIRT case-management SaaS / not full bug-bounty platform / not Transparenz clone)"
echo "UI: Settings → Sync CVD cases / CVD SLA evaluate"
