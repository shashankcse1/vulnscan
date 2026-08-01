#!/usr/bin/env bash
# Wave 37 — OSS analysis leadership: analysis policy, ignores, nuclei, CI decorate, portfolio vulns
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 37 OSS analysis → ${BASE} =="

echo "-- Analysis policy"
curl -sS -X PUT "${BASE}/api/v1/analysis/policy" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"maxCritical":0,"maxHigh":5,"failAtOrAbove":"CRITICAL"}' \
  | jq '{maxCritical,maxHigh,cue}' 2>/dev/null || true

echo "-- Ignore rule"
curl -sS -X PUT "${BASE}/api/v1/policies/ignores" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"kind":"CVE","pattern":"CVE-2099-0001","reason":"demo ignore"}' \
  | jq '{id,kind,pattern,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/policies/ignores" "${HDR[@]}" | jq '{count,cue}' 2>/dev/null || true

echo "-- Rule packs (builtins load these)"
curl -sS "${BASE}/api/v1/policies/rules" "${HDR[@]}" \
  | jq '{sast:(.sast|length),secrets:(.secrets|length),iac:(.iac|length),cue}' 2>/dev/null || true

echo "-- Nuclei import"
IMP=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"IMPORT\",\"target\":\"${ROOT}/samples/import/nuclei-sample.json\",\"options\":{\"format\":\"nuclei\"},\"wait\":true}")
SID=$(echo "$IMP" | jq -r '.id // empty')
echo "nucleiScan=$SID"
if [[ -n "${SID}" ]]; then
  curl -sS -X POST "${BASE}/api/v1/scans/${SID}/ci/decorate" "${HDR[@]}" -H 'Content-Type: application/json' \
    -d '{"dryRun":true,"provider":"github","opa":true}' \
    | jq '{passed,dryRun,status,cue}' 2>/dev/null || true
fi

echo "-- Portfolio vulns (create app if needed)"
APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"name":"wave37-app","owners":"appsec","criticality":2}')
AID=$(echo "$APP" | jq -r '.id // empty')
if [[ -n "${AID}" ]]; then
  curl -sS "${BASE}/api/v1/portfolio/${AID}/vulnerabilities" "${HDR[@]}" \
    | jq '{name,openFindings,bySeverity,cue}' 2>/dev/null || true
fi

echo "CI samples: samples/ci/jenkins/Jenkinsfile · samples/ci/azure-pipelines/vulnscan-gate.yml"
echo "OK — Wave 37 OSS analysis leadership"
