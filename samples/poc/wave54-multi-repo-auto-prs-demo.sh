#!/usr/bin/env bash
# Wave 54 — Dependabot multi-repo: repos CRUD, discover, preview-multi, run
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 54 multi-repo auto-PRs → ${BASE} =="

echo "-- Put multi-repo targets"
curl -sS -X PUT "${BASE}/api/v1/remediation/auto-prs/repos" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"repos":[{"ownerRepo":"acme/frontend","baseBranch":"main","ecosystems":["npm"]},{"ownerRepo":"acme/backend","baseBranch":"main","ecosystems":["maven"]}]}' \
  | jq '{count,repos:[.repos[]?|{ownerRepo,baseBranch,ecosystems}],cue}' 2>/dev/null || true

echo "-- List repos"
curl -sS "${BASE}/api/v1/remediation/auto-prs/repos" "${HDR[@]}" \
  | jq '{count,repos:[.repos[]?|.ownerRepo],cue}' 2>/dev/null || true

echo "-- Discover from inventory (dry-run)"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/repos/discover" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"limit":10}' \
  | jq '{count,candidates:[.candidates[]?|{ownerRepo,baseBranch,source}],cue}' 2>/dev/null || true

echo "-- Enable schedule (keep existing repos)"
curl -sS -X PUT "${BASE}/api/v1/remediation/auto-prs/config" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"enabled":true,"dryRun":true,"ecosystems":["npm","maven"],"maxPrsPerTick":6}' \
  | jq '{enabled,dryRun,repoCount,ecosystems,cue}' 2>/dev/null || true

echo "-- Preview multi"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/preview-multi" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '{repoCount,totalGroups,byRepo:[.byRepo[]?|{ownerRepo,groupCount,packageCandidates}],cue}' 2>/dev/null || true

echo "-- Run tick"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/run" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{}' \
  | jq '{planned,repoCount,plannedByRepo,groupCount,cue}' 2>/dev/null || true

echo "OK — Wave 54 multi-repo auto-PRs (not full Dependabot multi-org SaaS)"
