#!/usr/bin/env bash
# Wave 60 — Dependabot Fix-PR lifecycle: persisted runs, sync, close-findings
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 60 Fix-PR lifecycle → ${BASE} =="

echo "-- Lifecycle summary"
curl -sS "${BASE}/api/v1/remediation/auto-prs/lifecycle" "${HDR[@]}" \
  | jq '{runCount,prCount,byState,cue}' 2>/dev/null || true

echo "-- Register sample OPEN Fix-PR (lab)"
REG=$(curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/prs" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{
    "ownerRepo":"acme/demo",
    "branch":"vulnscan/fix-demo",
    "baseBranch":"main",
    "prUrl":"https://github.com/acme/demo/pull/42",
    "prNumber":42,
    "state":"OPEN",
    "dryRun":false,
    "findingIds":[]
  }')
echo "$REG" | jq '{id,state,ownerRepo,prNumber,cue}' 2>/dev/null || true
PR_ID=$(echo "$REG" | jq -r '.id // empty')

echo "-- List PRs / runs / history"
curl -sS "${BASE}/api/v1/remediation/auto-prs/prs?limit=10" "${HDR[@]}" \
  | jq '{count,byState,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/remediation/auto-prs/runs?limit=5" "${HDR[@]}" \
  | jq '{count,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/remediation/auto-prs/history?limit=5" "${HDR[@]}" \
  | jq '{count,source,cue}' 2>/dev/null || true

echo "-- Sync dry-run (force MERGED for lab without GITHUB_TOKEN)"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"forceState":"MERGED","limit":10}' \
  | jq '{dryRun,checked,updated,transitions:(.transitions|map({id,from,to,changed})),cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceState":"MERGED","limit":10}' \
  | jq '{dryRun,updated,cue}' 2>/dev/null || true

if [[ -n "$PR_ID" ]]; then
  echo "-- Close findings dry-run (id=${PR_ID})"
  curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/prs/${PR_ID}/close-findings" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"dryRun":true}' \
    | jq '{state,wouldClose,dryRun,cue}' 2>/dev/null || true
fi

echo "OK — Wave 60 Fix-PR lifecycle (not full Dependabot multi-org SaaS)"
