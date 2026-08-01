#!/usr/bin/env bash
# Wave 47 — Policy governance lite: rule health/validate/test + ignore preview/expiry
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 47 policy governance → ${BASE} =="

echo "-- Rule pack health"
curl -sS "${BASE}/api/v1/policies/rules/health" "${HDR[@]}" \
  | jq '{ruleCount,parseErrors,healthy,families:[.families[]|{family,ruleCount,executableCount,languages}],cue}' 2>/dev/null || true

echo "-- Validate custom rule YAML"
curl -sS -X POST "${BASE}/api/v1/policies/rules/validate" "${HDR[@]}" \
  -H 'Content-Type: text/yaml' \
  --data-binary @- <<'YAML' | jq '{valid,id,patternCount,languages,cue}' 2>/dev/null || true
id: sast.wave47-demo
languages: [java]
severity: HIGH
patterns:
  - "Statement.execute("
message: Possible SQL injection
remediation: Use prepared statements
YAML

echo "-- Dry-run test SAST rules"
curl -sS -X POST "${BASE}/api/v1/policies/rules/test" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"family":"sast","fixture":"Statement.execute(\"select \" + q);"}' \
  | jq '{rulesTested,hitCount,first:.hits[0],cue}' 2>/dev/null || true

echo "-- Ignore preview"
curl -sS -X POST "${BASE}/api/v1/policies/ignores/preview" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"CVE","pattern":"CVE-","scopeType":"GLOBAL"}' \
  | jq '{matchCount,samples:(.samples|length),cue}' 2>/dev/null || true

echo "-- Add scoped ignore (7d) + expire-sweep"
curl -sS -X PUT "${BASE}/api/v1/policies/ignores" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"CVE","pattern":"CVE-2099-0000","justification":"demo accept","scopeType":"REPO","scopeValue":"acme/app","expiresInDays":7}' \
  | jq '{id,pattern,scopeType,expiresAt,previewMatchCount,cue}' 2>/dev/null || true
curl -sS -X POST "${BASE}/api/v1/policies/ignores/expire-sweep" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"notify":false}' \
  | jq '{expired,notified,cue}' 2>/dev/null || true

echo "OK — Wave 47 policy governance (not SaaS Semgrep/Trivy cloud)"
