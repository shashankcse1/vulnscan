#!/usr/bin/env bash
# Wave 36 — OSS policy leadership: OPA gates, rule packs, Faraday/Sonar/DD imports, auto-PRs
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 36 OSS policy → ${BASE} =="

echo "-- OPA policies + rule packs"
curl -sS "${BASE}/api/v1/policies/opa" "${HDR[@]}" | jq '{policies,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/policies/rules" "${HDR[@]}" \
  | jq '{sast:(.sast|length),secrets:(.secrets|length),iac:(.iac|length),cue}' 2>/dev/null || true

echo "-- CODE scan + OPA gate"
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}/samples/vulnerable-app\",\"wait\":true}")
SID=$(echo "$SCAN" | jq -r '.id // empty')
echo "scanId=$SID"
if [[ -n "${SID}" ]]; then
  curl -sS "${BASE}/api/v1/scans/${SID}/gate/opa?policy=release" "${HDR[@]}" \
    | jq '{passed,policy,engine,violations,cue}' 2>/dev/null || true
fi

echo "-- Import Faraday / Sonar / DefectDojo samples"
for fmt in faraday sonar defectdojo; do
  f="${ROOT}/samples/import/${fmt}-sample.json"
  [[ -f "$f" ]] || continue
  IMP=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
    -d "{\"targetType\":\"IMPORT\",\"target\":\"${f}\",\"options\":{\"format\":\"${fmt}\"},\"wait\":true}")
  echo "$IMP" | jq --arg f "$fmt" '{format:$f,id,status,findingCount}' 2>/dev/null || true
done

echo "-- Auto remediation plan (dry-run)"
curl -sS -X POST "${BASE}/api/v1/remediation/auto-prs" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":true,"limit":3,"ownerRepo":"acme/demo"}' \
  | jq '{dryRun,planned,cue}' 2>/dev/null || true

echo "GitLab component: samples/ci/gitlab-ci/component/vulnscan-gate/"
echo "OK — Wave 36 OSS policy leadership"
