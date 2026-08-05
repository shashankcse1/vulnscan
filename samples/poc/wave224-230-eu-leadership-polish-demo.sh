#!/usr/bin/env bash
# Waves 224–230 — EU leadership polish demo
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
echo "== Wave 224–230 EU leadership polish @ ${BASE} =="

echo "-- 224 scoped identity --"
(cd "${ROOT}" && ./samples/reference/mssp/scoped-identity.sh) || true

echo "-- 226 offline capsule verify --"
(cd "${ROOT}" && ./samples/poc/capsule-verify.sh) || true

echo "-- 228 role-flavored nextAction --"
for role in manufacturer mssp dora-fi; do
  curl -sS "${BASE}/api/v1/compliance/eu/path/status?role=${role}" "${HDR[@]}" \
    | jq -c --arg r "$role" '(.euPath//.)|{role:$r,nextAction,completedSteps}' 2>/dev/null || true
done

echo "-- 229 week-ops acceptance freshness --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/path/weekly-digest" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '(.euPath//.)|{wave,openCounts:{isolationDrillOpen,acceptanceOpen,acceptanceAgeHours,totalOpen}}' 2>/dev/null || true

echo "-- 227 evaluator share history --"
curl -sS -X POST "${BASE}/api/v1/compliance/eu/proof/evaluator-share" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"role":"manufacturer","runIsolationDrill":false}' >/dev/null || true
curl -sS "${BASE}/api/v1/compliance/eu/proof/evaluator-shares?limit=3" "${HDR[@]}" \
  | jq '(.euProof//.)|{count,items:(.items//[])|map({pass,roleCue,createdAt})}' 2>/dev/null || true

echo "-- 225 QES return loop --"
PREP="$(curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/prepare" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false}')"
PACK="$(echo "${PREP}" | jq -r '.euQesHandoff.id // empty')"
HASH="$(echo "${PREP}" | jq -r '.euQesHandoff.capsuleHash // empty')"
if [[ -n "${PACK}" ]]; then
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/${PACK}/mark-sent" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq -c '(.euQesHandoff//.)|{status,sent}' 2>/dev/null || true
  curl -sS -X POST "${BASE}/api/v1/compliance/eu/qes-handoff/${PACK}/return" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"returnedHash\":\"${HASH}\"}" \
    | jq -c '(.euQesHandoff//.)|{status,hashMatch}' 2>/dev/null || true
fi

echo "OK — Waves 224–230 polish demo finished"
