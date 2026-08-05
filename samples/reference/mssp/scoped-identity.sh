#!/usr/bin/env bash
# Wave 224 — MSSP scoped identity demo cue
# Shows unscoped ops key vs X-Tenant-Id scoped portal summary.
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== MSSP scoped identity @ ${BASE} =="

echo "-- unscoped summary (expect scoped=false) --"
curl -sS "${BASE}/api/v1/mssp/portal/summary" "${HDR[@]}" \
  | jq '(.msspPortal // .) | {scoped,scopeCue,customers,wave}'

TENANT="${MSSP_TENANT_ID:-}"
if [[ -z "${TENANT}" ]]; then
  echo "-- create demo tenant for bound token (optional) --"
  CREATE="$(curl -sS -X POST "${BASE}/api/v1/tenants" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"mssp-scoped-demo","slug":"mssp-scoped-demo"}' 2>/dev/null || true)"
  TENANT="$(echo "${CREATE}" | jq -r '.id // .tenant.id // empty' 2>/dev/null || true)"
fi

if [[ -n "${TENANT}" ]]; then
  echo "-- scoped summary with X-Tenant-Id=${TENANT} (expect scoped=true) --"
  curl -sS "${BASE}/api/v1/mssp/portal/summary" "${HDR[@]}" -H "X-Tenant-Id: ${TENANT}" \
    | jq '(.msspPortal // .) | {scoped,scopeCue,customers,tenantId,wave}'

  echo "-- optional tenant-bound API token --"
  TOK="$(curl -sS -X POST "${BASE}/api/v1/api-tokens" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"mssp-scoped-demo\",\"role\":\"ANALYST\",\"tenantId\":\"${TENANT}\"}" 2>/dev/null || true)"
  RAW="$(echo "${TOK}" | jq -r '.token // .rawToken // empty' 2>/dev/null || true)"
  if [[ -n "${RAW}" ]]; then
    curl -sS "${BASE}/api/v1/mssp/portal/summary" -H "X-API-Key: ${RAW}" \
      | jq '(.msspPortal // .) | {scoped,scopeCue,tenantId,customers}'
  else
    echo "(token create skipped or unavailable — X-Tenant-Id path above is enough)"
  fi
else
  echo "Set MSSP_TENANT_ID to demonstrate scoped=true without creating a tenant."
fi
echo "OK — Wave 224 scoped-identity cues"
