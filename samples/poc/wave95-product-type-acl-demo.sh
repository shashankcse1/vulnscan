#!/usr/bin/env bash
# Wave 95 — DefectDojo Product Type members / ACL evaluate lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 95 Product Type ACL → ${BASE} =="

echo "-- Ensure Product Types"
curl -sS -X POST "${BASE}/api/v1/product-types/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"bindExisting":true}' \
  | jq '{created,boundProducts,cue}' 2>/dev/null || true

TYPE_ID=$(curl -sS "${BASE}/api/v1/product-types?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty' 2>/dev/null || true)

if [[ -z "${TYPE_ID:-}" ]]; then
  echo "No product types available" >&2
  exit 1
fi

echo "-- Seed ACL members (forceSeed)"
curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/acl/seed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true}' \
  | jq '{upserted,skipped,cue}' 2>/dev/null || true

echo "-- Members"
curl -sS "${BASE}/api/v1/product-types/${TYPE_ID}/members" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({subject,role,source})}' 2>/dev/null || true

echo "-- Upsert contractor VIEWER → ANALYST"
curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/members" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"contractor","role":"VIEWER"}' \
  | jq '{subject,role,cue}' 2>/dev/null || true

MEMBER_ID=$(curl -sS "${BASE}/api/v1/product-types/${TYPE_ID}/members" "${HDR[@]}" \
  | jq -r '.items[]|select(.subject=="contractor")|.id' 2>/dev/null | head -n1 || true)

if [[ -n "${MEMBER_ID:-}" ]]; then
  curl -sS -X PUT "${BASE}/api/v1/product-types/${TYPE_ID}/members/${MEMBER_ID}" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"role":"ANALYST"}' \
    | jq '{subject,role}' 2>/dev/null || true
fi

echo "-- Evaluate ALLOW (appsec-lead/LEAD) + DENY (developer/MANAGE)"
curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/acl/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"appsec-lead","action":"LEAD"}' \
  | jq '{decision,matchedRole,action,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/product-types/${TYPE_ID}/acl/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"subject":"developer","action":"MANAGE"}' \
  | jq '{decision,matchedRole,action,cue}' 2>/dev/null || true

echo "-- Summary + CSV export"
curl -sS "${BASE}/api/v1/product-types/${TYPE_ID}/acl/summary" "${HDR[@]}" \
  | jq '{members,byRole,evaluations,allows,denies,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/product-types/${TYPE_ID}/acl/export?format=csv&limit=10" "${HDR[@]}" \
  | jq '{format,count,csv:(.csv//""|split("\n")|.[0:4])}' 2>/dev/null || true

echo "OK — Wave 95 Product Type ACL lite (advisory soft ACL; not full DD authz / SSO group sync SaaS)"
echo "UI: Portfolio → Product types → Seed ACL / Members / Evaluate / Export"
