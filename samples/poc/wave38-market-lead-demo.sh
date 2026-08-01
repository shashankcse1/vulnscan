#!/usr/bin/env bash
# Wave 38 — market leadership: analysis license/EPSS, assign rules, findings query, SBOM diff
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 38 market lead → ${BASE} =="

echo "-- Analysis policy (license + EPSS)"
curl -sS -X PUT "${BASE}/api/v1/analysis/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"maxCritical":0,"maxHigh":10,"forbiddenLicenses":"GPL-3.0,AGPL-3.0","blockEpssAbove":0.7}' \
  | jq '{maxCritical,forbiddenLicenses,blockEpssAbove,cue}' 2>/dev/null || true

echo "-- Assign rule + auto-triage dry-run"
curl -sS -X POST "${BASE}/api/v1/policies/assign-rules" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"name":"critical-oncall","matchSeverity":"CRITICAL","matchUnassigned":true,"assignee":"appsec-oncall","priority":10}' \
  | jq '{id,assignee,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/cnapp/program/auto-triage/apply" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"limit":10}' | jq '{dryRun,planned,cue}' 2>/dev/null || true

echo "-- Findings query language"
curl -sS "${BASE}/api/v1/findings?q=severity:CRITICAL%20assignee:none&envelope=true&limit=20" "${HDR[@]}" \
  | jq '{total,q,cue:(.items|length)}' 2>/dev/null || true

echo "-- CODE scan + policy evaluate"
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}/samples/vulnerable-app\",\"wait\":true}")
SID=$(echo "$SCAN" | jq -r '.id // empty')
if [[ -n "${SID}" ]]; then
  curl -sS -X POST "${BASE}/api/v1/analysis/policy/evaluate" "${HDR[@]}" -H 'Content-Type: application/json' \
    -d "{\"scanId\":\"${SID}\"}" | jq '{passed,critical,licenseHits,epssHits,violations,cue}' 2>/dev/null || true
fi

echo "-- SBOM list + diff (if ≥2 SBOMs)"
IDS=($(curl -sS "${BASE}/api/v1/sboms?limit=5" "${HDR[@]}" | jq -r '.[].id // empty' 2>/dev/null || true))
if [[ ${#IDS[@]} -ge 2 ]]; then
  curl -sS "${BASE}/api/v1/sboms/${IDS[0]}/diff?against=${IDS[1]}" "${HDR[@]}" \
    | jq '{added,removed,upgraded,cue}' 2>/dev/null || true
else
  echo "(need two SBOMs — upload via PUT /api/v1/bom to exercise diff)"
fi

echo "OK — Wave 38 market leadership"
