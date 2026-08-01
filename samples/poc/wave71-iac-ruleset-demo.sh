#!/usr/bin/env bash
# Wave 71 — Trivy/Checkov IaC ruleset registry lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 71 IaC ruleset registry → ${BASE} =="

echo "-- Catalog (bundled terraform-cis / kubernetes-cis / …)"
curl -sS "${BASE}/api/v1/policies/iac-rulesets" "${HDR[@]}" \
  | jq '{count,bundled:(.bundled//[])|map(.name),cue}' 2>/dev/null || true

echo "-- Create custom ruleset"
RS=$(curl -sS -X POST "${BASE}/api/v1/policies/iac-rulesets" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"lab-tf-k8s","description":"Wave 71 demo","frameworks":["terraform","kubernetes"],"severity":"HIGH","engine":"BOTH"}')
echo "$RS" | jq '{id,name,frameworks,severity}' 2>/dev/null || true
RS_ID=$(echo "$RS" | jq -r '.id // empty')

echo "-- Validate + resolve (options.frameworks)"
curl -sS -X POST "${BASE}/api/v1/policies/iac-rulesets/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"frameworks":["terraform"],"severity":"MEDIUM"}' \
  | jq '{valid,checkovArgs,trivyArgs,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/policies/iac-rulesets/resolve" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"frameworks":["dockerfile"],"severity":"HIGH"}' \
  | jq '{source,frameworks,checkovArgs,trivyArgs,cue}' 2>/dev/null || true

APP_ID="${APP_ID:-}"
if [[ -z "$APP_ID" ]]; then
  echo "-- Create demo application"
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave71-demo-app","owners":"appsec"}')
  APP_ID=$(echo "$APP" | jq -r '.id // empty')
  echo "$APP" | jq '{id,name}' 2>/dev/null || true
fi

if [[ -n "$APP_ID" && -n "$RS_ID" ]]; then
  echo "-- Bind ruleset to application ${APP_ID}"
  curl -sS -X PUT "${BASE}/api/v1/applications/${APP_ID}/iac-rulesets" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"rulesetIds\":[\"${RS_ID}\"],\"mode\":\"REPLACE\"}" \
    | jq '{count,resolved:(.resolved|{source,frameworks,checkovArgs}),cue}' 2>/dev/null || true

  echo "-- Preview resolve"
  curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/iac-rulesets/preview" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{source,frameworks,severity,checkovArgs,trivyArgs}' 2>/dev/null || true
fi

echo "OK — Wave 71 Trivy/Checkov IaC ruleset registry (not Bridgecrew / Prisma Cloud SaaS)"
echo "    IAC scans honor options.frameworks / checks / applicationId → Checkov/Trivy args"
