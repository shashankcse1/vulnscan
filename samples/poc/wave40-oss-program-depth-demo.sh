#!/usr/bin/env bash
# Wave 40 — OSS program depth: multi-ecosystem auto-PRs, SLA policy, exceptions, portfolio health, DD export
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 40 OSS program depth → ${BASE} =="

echo "-- Multi-ecosystem auto-PR config + tick"
curl -sS -X PUT "${BASE}/api/v1/remediation/auto-prs/config" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"enabled":true,"dryRun":true,"ecosystems":["npm","maven","pip","go"],"maxPrsPerTick":8}' \
  | jq '{enabled,ecosystems,dryRun,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/run" "${HDR[@]}" -H 'Content-Type: application/json' -d '{}' \
  | jq '{ok,planned,plannedByEcosystem:(.plannedByEcosystem|keys),cue}' 2>/dev/null || true

echo "-- SLA policy CRUD"
curl -sS -X PUT "${BASE}/api/v1/cnapp/sla/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"defaults":{"CRITICAL":7,"HIGH":30,"MEDIUM":90,"LOW":180,"INFO":365},"accelerators":{"kevDays":{"CRITICAL":2}}}' \
  | jq '{source,defaults,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/cnapp/sla/policy" "${HDR[@]}" | jq '{source,defaults}' 2>/dev/null || true

echo "-- Portfolio health"
curl -sS "${BASE}/api/v1/portfolio/health" "${HDR[@]}" | jq '{projectCount,grades,cue}' 2>/dev/null || true

echo "-- Exception expire-sweep"
curl -sS -X POST "${BASE}/api/v1/exceptions/expire-sweep" "${HDR[@]}" -H 'Content-Type: application/json' -d '{}' \
  | jq '{expired,notified,cue}' 2>/dev/null || true

echo "-- DefectDojo export (dry)"
curl -sS -X POST "${BASE}/api/v1/integrations/defectdojo/export" "${HDR[@]}" -H 'Content-Type: application/json' -d '{}' \
  | jq '{count,format,cue}' 2>/dev/null || true

echo "OK — Wave 40 OSS program depth"
echo "Plan: docs/AGENT_2H_RUN_PLAN.md"
