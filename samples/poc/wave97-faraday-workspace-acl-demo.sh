#!/usr/bin/env bash
# Wave 97 — Faraday workspace members / ACL evaluate lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 97 Faraday workspace ACL → ${BASE} =="

echo "-- Sync workspaces (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{upserted,mode,cue}' 2>/dev/null || true

WS_ID=$(curl -sS "${BASE}/api/v1/integrations/faraday/workspaces?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -z "${WS_ID:-}" ]]; then
  echo "No Faraday workspaces available" >&2
  exit 1
fi

echo "-- Seed ACL members"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/${WS_ID}/acl/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true}' \
  | jq '{upserted,skipped,cue}' 2>/dev/null || true

echo "-- Members"
curl -sS "${BASE}/api/v1/integrations/faraday/workspaces/${WS_ID}/members" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({subject,role,source})}' 2>/dev/null || true

echo "-- Evaluate ALLOW (faraday-lead/MANAGE) + DENY (observer/MANAGE)"
curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/${WS_ID}/acl/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"faraday-lead","action":"MANAGE"}' \
  | jq '{decision,matchedRole,action,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/integrations/faraday/workspaces/${WS_ID}/acl/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"observer","action":"MANAGE"}' \
  | jq '{decision,matchedRole,action}' 2>/dev/null || true

echo "-- Summary + CSV export"
curl -sS "${BASE}/api/v1/integrations/faraday/workspaces/acl/summary" "${HDR[@]}" \
  | jq '{workspaces,withAcl,members,byRole,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/integrations/faraday/workspaces/${WS_ID}/acl/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:4])}' 2>/dev/null || true

echo "OK — Wave 97 Faraday workspace ACL lite (not full Faraday multi-tenant RBAC / finding bi-sync SaaS)"
echo "UI: Settings → Faraday workspace ACL"
