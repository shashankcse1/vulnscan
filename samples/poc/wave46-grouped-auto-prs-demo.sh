#!/usr/bin/env bash
# Wave 46 — Dependabot grouped-PR lite: groupRules, preview, run groups, history
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 46 grouped auto-PRs → ${BASE} =="

echo "-- Configure group rules"
curl -sS -X PUT "${BASE}/api/v1/remediation/auto-prs/config" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{
    "enabled": true,
    "dryRun": true,
    "ecosystems": ["npm","maven","pip"],
    "maxPrsPerTick": 6,
    "groupRules": [
      {"name":"npm-prod","ecosystem":"npm","dependencyType":"production","maxMembers":10},
      {"name":"maven-all","ecosystem":"maven","dependencyType":"all","maxMembers":8}
    ]
  }' | jq '{enabled,ecosystems,groupRules,cue}' 2>/dev/null || true

echo "-- Preview grouped candidates"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{groupCount,packageCandidates,groups:[.groups[]?|{name,memberCount,maxSeverity,gate,title}],cue}' 2>/dev/null || true

echo "-- Run tick (includes groups)"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs/run" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{planned,groupCount,status,ok,cue}' 2>/dev/null || true

echo "-- History"
curl -sS "${BASE}/api/v1/remediation/auto-prs/history?limit=5" "${HDR[@]}" \
  | jq '{count,items,cue}' 2>/dev/null || true

echo "OK — Wave 46 grouped auto-PRs (single-repo/config scope; not full Dependabot multi-repo)"
