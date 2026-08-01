#!/usr/bin/env bash
# Wave 78 — Dependabot multi-org auto-PR / security-alerts lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 78 multi-org auto-PRs → ${BASE} =="

echo "-- Put org catalog (acme + widgets)"
curl -sS -X PUT "${BASE}/api/v1/remediation/auto-prs/orgs" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"orgs":[{"orgLogin":"acme"},{"orgLogin":"widgets"}]}' \
  | jq '{count,orgs:(.orgs//[])|map(.orgLogin),allowlist,cue}' 2>/dev/null || true

echo "-- Sync orgs (forceSeed) + merge into Wave 54 repos"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/orgs/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"orgs":["acme","widgets"],"forceSeed":true,"dryRun":false,"confirmAction":true,"mergeRepos":true}' \
  | jq '{synced,reposMerged,count,cue}' 2>/dev/null || true

echo "-- Preview by org"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/preview-by-org" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{orgCount,repoCount,totalGroups,byOrg:(.byOrg//[])|map({orgLogin,repoCount,totalGroups}),cue}' 2>/dev/null || true

echo "-- Security alerts sync by org + summary byOrg"
curl -sS -X POST "${BASE}/api/v1/remediation/security-alerts/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"orgs":["acme"],"forceSeed":true,"dryRun":false,"limit":9}' \
  | jq '{mode,upserted,repos,cue}' 2>/dev/null || true

curl -sS "${BASE}/api/v1/remediation/security-alerts?org=acme&limit=5" "${HDR[@]}" \
  | jq '{count,byOrg,items:(.items//[])|map({orgLogin,ownerRepo,severity,packageName})}' 2>/dev/null || true

curl -sS "${BASE}/api/v1/remediation/security-alerts/summary" "${HDR[@]}" \
  | jq '{total,open,byOrg,cue}' 2>/dev/null || true

echo "OK — Wave 78 Dependabot multi-org lite (not full multi-org SaaS / GitHub App matrix)"
