#!/usr/bin/env bash
# Wave 51 — License compliance ops: summary, violations, evaluate, packages, CSV
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 51 license compliance → ${BASE} =="

echo "-- Analysis policy allow/deny"
curl -sS -X PUT "${BASE}/api/v1/analysis/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"maxCritical":99,"maxHigh":99,"forbiddenLicenses":"GPL-3.0,AGPL-3.0,SSPL-1.0","allowedLicenses":"MIT,APACHE-2.0,BSD-3-CLAUSE"}' \
  | jq '{forbiddenLicenses,allowedLicenses}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/licenses/summary" "${HDR[@]}" \
  | jq '{licenseCount,denied,allowed,review,unknown,risk,top:(.licenses[0:3]),cue}' 2>/dev/null || true

echo "-- Violations"
curl -sS "${BASE}/api/v1/licenses/violations?limit=10" "${HDR[@]}" \
  | jq '{count,items:[.items[]?|{licenseId,complianceStatus,packageName,location}],cue}' 2>/dev/null || true

echo "-- Evaluate"
curl -sS -X POST "${BASE}/api/v1/licenses/evaluate" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"licenses":["MIT","GPL-3.0","UNKNOWN-LICENSE"]}' \
  | jq '{passed,denied,allowed,review,results,cue}' 2>/dev/null || true

echo "-- Packages"
curl -sS "${BASE}/api/v1/licenses/packages?limit=10" "${HDR[@]}" \
  | jq '{count,packages:[.packages[]?|{package,licenses,worstStatus}],cue}' 2>/dev/null || true

echo "-- CSV export (head)"
curl -sS "${BASE}/api/v1/licenses/export?format=csv&limit=10" "${HDR[@]}" | head -n 8 || true

echo "OK — Wave 51 license compliance (not FOSSA SaaS graph)"
