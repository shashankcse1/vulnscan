#!/usr/bin/env bash
# Wave 39 — program ops: auto-PR schedule, license inventory, digests, diffBase CODE scan
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 39 program ops → ${BASE} =="

echo "-- Auto-PR schedule config + tick"
curl -sS -X PUT "${BASE}/api/v1/remediation/auto-prs/config" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"enabled":true,"dryRun":true,"maxPrsPerTick":3,"baseBranch":"main"}' \
  | jq '{enabled,dryRun,maxPrsPerTick,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/remediation/auto-prs/status" "${HDR[@]}" | jq '{envArmed,enabledConfigs,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/run" "${HDR[@]}" -H 'Content-Type: application/json' -d '{}' \
  | jq '{ok,planned,cue}' 2>/dev/null || true

echo "-- License inventory + allow-list policy"
curl -sS -X PUT "${BASE}/api/v1/analysis/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"forbiddenLicenses":"GPL-3.0,AGPL-3.0","allowedLicenses":"MIT,APACHE-2.0,BSD-3-CLAUSE"}' \
  | jq '{forbiddenLicenses,allowedLicenses}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/licenses?root=${ROOT}" "${HDR[@]}" \
  | jq '{count,deniedCount,policyDeny,cue}' 2>/dev/null || true

echo "-- Digest status + scheduled run"
curl -sS "${BASE}/api/v1/digests/status" "${HDR[@]}" | jq '{armed,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/digests/run-scheduled?kind=daily" "${HDR[@]}" -H 'Content-Type: application/json' -d '{}' \
  | jq '{kind,event,sent,cue}' 2>/dev/null || true

echo "-- CODE scan with diffBase / changedFiles"
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}\",\"wait\":true,\"options\":{\"changedFiles\":\"README.md\",\"includeSecrets\":\"false\"}}")
echo "$SCAN" | jq '{id,status,findingCount}' 2>/dev/null || true

echo "CI: samples/ci/github-actions/vulnscan-gate.yml uses options.diffBase on PRs"
echo "OK — Wave 39 program ops"
