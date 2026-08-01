#!/usr/bin/env bash
# Wave 44 — CI decorate leadership: OPA gallery, gate SARIF, bitbucket/gitea decorate
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 44 CI decorate leadership → ${BASE} =="

echo "-- OPA pack gallery"
curl -sS "${BASE}/api/v1/policies/opa/gallery" "${HDR[@]}" \
  | jq '{count,packs:[.packs[]|{name,title,summary}],cue}' 2>/dev/null || true

echo "-- CODE scan + gate/sarif (ci pack)"
SCAN=$(curl -sS -X POST "${BASE}/api/v1/scans" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d "{\"targetType\":\"CODE\",\"target\":\"${ROOT}\",\"wait\":true,\"options\":{\"includeSecrets\":\"false\",\"semgrep\":\"false\"}}")
ID=$(echo "$SCAN" | jq -r '.id')
echo "scanId=$ID"
curl -sS "${BASE}/api/v1/scans/${ID}/gate/opa?policy=ci" "${HDR[@]}" | jq '{policy,passed,violations,cue}' 2>/dev/null || true
curl -sS "${BASE}/api/v1/scans/${ID}/gate/sarif?policy=ci" "${HDR[@]}" \
  | jq '{passed,annotatedFindings,sarifVersion:.sarif.version,cue}' 2>/dev/null || true

echo "-- CI decorate dry-run (bitbucket + gitea)"
curl -sS -X POST "${BASE}/api/v1/scans/${ID}/ci/decorate" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"provider":"bitbucket","dryRun":true,"policy":"ci"}' \
  | jq '{provider,passed,annotations:(.annotations|length),cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/scans/${ID}/ci/decorate" "${HDR[@]}" -H 'Content-Type: application/json' \
  -d '{"provider":"gitea","dryRun":true,"policy":"ci"}' \
  | jq '{provider,passed,annotations:(.annotations|length),cue}' 2>/dev/null || true

echo "Samples: samples/ci/bitbucket-pipelines/vulnscan-gate.yml , samples/ci/gitea/vulnscan-gate.yml"
echo "OK — Wave 44 CI decorate leadership"
