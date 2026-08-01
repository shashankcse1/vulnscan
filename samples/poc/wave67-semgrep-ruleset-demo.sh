#!/usr/bin/env bash
# Wave 67 — Semgrep project ruleset registry lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 67 Semgrep ruleset registry → ${BASE} =="

echo "-- Catalog (bundled auto / p/ci / p/security-audit / …)"
curl -sS "${BASE}/api/v1/policies/rulesets" "${HDR[@]}" \
  | jq '{count,bundled:(.bundled//[])|map(.name),cue}' 2>/dev/null || true

echo "-- Create custom ruleset"
RS=$(curl -sS -X POST "${BASE}/api/v1/policies/rulesets" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"lab-ci-audit","description":"Wave 67 demo","configs":["p/ci","p/security-audit"],"languages":["java"]}')
echo "$RS" | jq '{id,name,configs}' 2>/dev/null || true
RS_ID=$(echo "$RS" | jq -r '.id // empty')

echo "-- Validate + resolve (options.semgrepConfig)"
curl -sS -X POST "${BASE}/api/v1/policies/rulesets/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"configs":["p/ci","auto"]}' \
  | jq '{valid,resolvedConfigs,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/policies/rulesets/resolve" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"semgrepConfig":"p/secrets"}' \
  | jq '{source,configs,semgrepArgs,cue}' 2>/dev/null || true

APP_ID="${APP_ID:-}"
if [[ -z "$APP_ID" ]]; then
  echo "-- Create demo application"
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave67-demo-app","owners":"appsec"}')
  APP_ID=$(echo "$APP" | jq -r '.id // empty')
  echo "$APP" | jq '{id,name}' 2>/dev/null || true
fi

if [[ -n "$APP_ID" && -n "$RS_ID" ]]; then
  echo "-- Bind ruleset to application ${APP_ID}"
  curl -sS -X PUT "${BASE}/api/v1/applications/${APP_ID}/rulesets" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"rulesetIds\":[\"${RS_ID}\"],\"mode\":\"REPLACE\"}" \
    | jq '{count,resolved:(.resolved|{source,configs}),cue}' 2>/dev/null || true

  echo "-- Preview resolve"
  curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/rulesets/preview" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{source,configs,semgrepArgs}' 2>/dev/null || true
fi

echo "OK — Wave 67 Semgrep ruleset registry (not Semgrep App / Registry SaaS sync)"
echo "    CODE scans honor options.semgrepConfig / configs / applicationId → --config"
