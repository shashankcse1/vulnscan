#!/usr/bin/env bash
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
KEY_H=(); [[ -n "${VULNSCAN_API_KEY:-}" ]] && KEY_H+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
TENANT="${VULNSCAN_TENANT_ID:-}"
TH=(); [[ -n "$TENANT" ]] && TH+=(-H "X-Tenant-Id: ${TENANT}")
echo "== Wave 198 MSSP portal @ ${BASE} =="
curl -sS "${BASE}/api/v1/mssp/portal/summary" "${KEY_H[@]}" "${TH[@]}" | jq '(.msspPortal//.)|{customers,customersWithScorecard,openSlaAlerts,wave}'
curl -sS "${BASE}/api/v1/mssp/portal/customers" "${KEY_H[@]}" "${TH[@]}" | jq '(.msspPortal//.)|{count,items:[.items[:2][]|{remoteId,scorecardGrade,lastCapsuleLinkStatus}]}'
