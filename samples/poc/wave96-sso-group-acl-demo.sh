#!/usr/bin/env bash
# Wave 96 — Product Type SSO group → ACL bind lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 96 SSO group ACL → ${BASE} =="

echo "-- Ensure Product Types"
curl -sS -X POST "${BASE}/api/v1/product-types/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"bindExisting":true}' \
  | jq '{created,boundProducts,cue}' 2>/dev/null || true

TYPE_ID=$(curl -sS "${BASE}/api/v1/product-types?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

echo "-- Sync SSO group catalog (forceSeed + autoBind)"
curl -sS -X POST "${BASE}/api/v1/product-types/sso-groups/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"autoBind":true}' \
  | jq '{mode,upserted,bound,cue}' 2>/dev/null || true

echo "-- Catalog"
curl -sS "${BASE}/api/v1/product-types/sso-groups" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({groupKey,displayName,memberSubject})}' 2>/dev/null || true

if [[ -n "${TYPE_ID:-}" ]]; then
  echo "-- Bind eng-appsec → LEAD on type ${TYPE_ID}"
  curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/sso-groups/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"groupKey":"eng-appsec","role":"LEAD"}' \
    | jq '{groupKey,role,cue}' 2>/dev/null || true

  echo "-- Apply bindings → SSO_GROUP members"
  curl -sS -X POST "${BASE}/api/v1/product-types/sso-groups/apply" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"dryRun\":false,\"productTypeId\":\"${TYPE_ID}\"}" \
    | jq '{membersApplied,membersRemoved,cue}' 2>/dev/null || true

  echo "-- Evaluate with groups[] (ALLOW eng-appsec/LEAD, DENY dev-platform/MANAGE)"
  curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/acl/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"subject":"alice","action":"LEAD","groups":["eng-appsec"]}' \
    | jq '{decision,matchedRole,matchedVia,cue}' 2>/dev/null || true

  curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/acl/evaluate" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"subject":"bob","action":"MANAGE","groups":["dev-platform"]}' \
    | jq '{decision,matchedRole,matchedVia}' 2>/dev/null || true
fi

echo "-- Summary + export"
curl -sS "${BASE}/api/v1/product-types/sso-groups/summary" "${HDR[@]}" \
  | jq '{groups,bindings,ssoGroupMembers,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/product-types/sso-groups/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:4])}' 2>/dev/null || true

echo "OK — Wave 96 SSO group ACL lite (not full OIDC IdP / DD authz / federation SaaS)"
echo "UI: Portfolio → Sync SSO groups / Apply / Evaluate with groups"
