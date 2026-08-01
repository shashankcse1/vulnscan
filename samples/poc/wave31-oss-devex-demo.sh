#!/usr/bin/env bash
# Wave 31 — OSS DevEx + Registry leadership: quality gates, Harbor-lite, DD Test/Endpoint
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 31 OSS DevEx → ${BASE} =="

echo "-- Quality gate policies"
curl -sS "${BASE}/api/v1/policies/quality-gates" "${HDR[@]}" \
  | jq '{policies:[.policies[]|{name,failAtOrAbove,blockUnsignedImages}],cue}' 2>/dev/null || true

echo "-- CODE scan + strict gate"
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}/samples/vulnerable-app\",\"wait\":true}")
ID=$(echo "$SCAN" | jq -r '.id // empty' 2>/dev/null || true)
echo "$SCAN" | jq '{id,status,targetType}' 2>/dev/null || echo "$SCAN"
if [[ -n "${ID}" && "${ID}" != "null" ]]; then
  curl -sS "${BASE}/api/v1/scans/${ID}/gate?policy=strict" "${HDR[@]}" \
    | jq '{passed,policy,failAtOrAbove,violations:(.violations|length)}' 2>/dev/null || true
fi

echo "-- Harbor-lite registry project"
PROJ=$(curl -sS -X POST "${BASE}/api/v1/registries/projects" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"wave31-alpine","registryHost":"docker.io","projectPath":"library/alpine","tags":"latest"}')
PROJ_ID=$(echo "$PROJ" | jq -r '.id // empty' 2>/dev/null || true)
echo "$PROJ" | jq '{id,name,target,cue}' 2>/dev/null || echo "$PROJ"
if [[ -n "${PROJ_ID}" && "${PROJ_ID}" != "null" ]]; then
  curl -sS -X POST "${BASE}/api/v1/registries/projects/${PROJ_ID}/scan" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"wait":false,"tags":"latest"}' \
    | jq '{projectId,scanId,status,cue}' 2>/dev/null || true
  curl -sS "${BASE}/api/v1/registries/projects/${PROJ_ID}/images" "${HDR[@]}" \
    | jq '{count:(.images|length),cue}' 2>/dev/null || true
fi

echo "-- Engagement Test / Endpoint lite"
ENG=$(curl -sS -X POST "${BASE}/api/v1/engagements" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Wave31 engagement"}')
ENG_ID=$(echo "$ENG" | jq -r '.id // empty' 2>/dev/null || true)
echo "$ENG" | jq '{id,title}' 2>/dev/null || echo "$ENG"
if [[ -n "${ENG_ID}" && "${ENG_ID}" != "null" ]]; then
  if [[ -n "${ID}" && "${ID}" != "null" ]]; then
    curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/tests" "${HDR[@]}" \
      -H 'Content-Type: application/json' \
      -d "{\"scanId\":\"${ID}\",\"name\":\"CODE test\"}" \
      | jq '{id,name,testType,scanId}' 2>/dev/null || true
  fi
  curl -sS -X POST "${BASE}/api/v1/engagements/${ENG_ID}/endpoints" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"host":"api.example","path":"/v1/health","method":"GET"}' \
    | jq '{id,host,path,method}' 2>/dev/null || true
  curl -sS "${BASE}/api/v1/engagements/${ENG_ID}/tree" "${HDR[@]}" \
    | jq '{tests:(.tests|length),endpoints:(.endpoints|length),cue}' 2>/dev/null || true
fi

echo "GH Action: .github/actions/vulnscan-scan · workflow .github/workflows/vulnscan-example.yml"
echo "UI: /registries · /portfolio engagements · Scan detail gate policy"
echo "OK — Wave 31 OSS DevEx + Registry leadership"
