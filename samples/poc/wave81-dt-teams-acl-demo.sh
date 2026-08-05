#!/usr/bin/env bash
# Wave 81 — Dependency-Track teams / ACL / notification rules lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 81 DT teams/ACL/notifications → ${BASE} =="

echo "-- Sync teams (forceSeed lab / live VULNSCAN_DT_* when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/teams/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- List teams"
curl -sS "${BASE}/api/v1/integrations/dependency-track/teams?limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,bound,memberCount,localGroup})}' 2>/dev/null || true

TEAM=$(curl -sS "${BASE}/api/v1/integrations/dependency-track/teams?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')
if [[ -n "$TEAM" ]]; then
  echo "-- Bind first team → local group"
  curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/teams/${TEAM}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"localGroup":"appsec-reviewers"}' \
    | jq '{name,localGroup,bound,cue}' 2>/dev/null || true
fi

echo "-- Seed ACL demo (ensures projects + team×role rows)"
curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/acl/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false}' \
  | jq '{upserted,items:(.items//[])|map({projectName,teamName,role}),cue}' 2>/dev/null || true

echo "-- Sync notification rules"
curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/notifications/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,cue}' 2>/dev/null || true

echo "-- Preview notification → local channel mapping (dry-run)"
curl -sS -X POST "${BASE}/api/v1/integrations/dependency-track/notifications/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"limit":5}' \
  | jq '{previewed,items:(.items//[])|map({name,triggerType,localEvent,wouldBind}),cue}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/dependency-track/teams/summary" "${HDR[@]}" \
  | jq '{teams,bound,members,projectsWithAcl,notificationRules,notificationsBound,cue}' 2>/dev/null || true

echo "OK — Wave 81 DT teams/ACL/notifications lite (not finding bidirectional sync / full DT SaaS ACL)"
