#!/usr/bin/env bash
# Wave 73 — Nuclei template registry lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 73 Nuclei template registry → ${BASE} =="

echo "-- Catalog (bundled cves / exposures / misconfiguration / …)"
curl -sS "${BASE}/api/v1/policies/nuclei-templatesets" "${HDR[@]}" \
  | jq '{count,bundled:(.bundled//[])|map(.name),cue}' 2>/dev/null || true

echo "-- Create custom templateset"
RS=$(curl -sS -X POST "${BASE}/api/v1/policies/nuclei-templatesets" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"lab-cve-exposure","description":"Wave 73 demo","tags":["cve","exposure"],"severities":["critical","high"]}')
echo "$RS" | jq '{id,name,tags,severities}' 2>/dev/null || true
RS_ID=$(echo "$RS" | jq -r '.id // empty')

echo "-- Validate + resolve (options.tags)"
curl -sS -X POST "${BASE}/api/v1/policies/nuclei-templatesets/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"tags":["cve"],"severities":["critical","high"]}' \
  | jq '{valid,nucleiArgs,cue}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/policies/nuclei-templatesets/resolve" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"tags":["misconfig"],"severities":["high"]}' \
  | jq '{source,tags,nucleiArgs,cue}' 2>/dev/null || true

APP_ID="${APP_ID:-}"
if [[ -z "$APP_ID" ]]; then
  echo "-- Create demo application"
  APP=$(curl -sS -X POST "${BASE}/api/v1/applications" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"name":"wave73-demo-app","owners":"appsec"}')
  APP_ID=$(echo "$APP" | jq -r '.id // empty')
  echo "$APP" | jq '{id,name}' 2>/dev/null || true
fi

if [[ -n "$APP_ID" && -n "$RS_ID" ]]; then
  echo "-- Bind templateset to application ${APP_ID}"
  curl -sS -X PUT "${BASE}/api/v1/applications/${APP_ID}/nuclei-templatesets" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "{\"templatesetIds\":[\"${RS_ID}\"],\"mode\":\"REPLACE\"}" \
    | jq '{count,resolved:(.resolved|{source,tags,nucleiArgs}),cue}' 2>/dev/null || true

  echo "-- Preview resolve"
  curl -sS -X POST "${BASE}/api/v1/applications/${APP_ID}/nuclei-templatesets/preview" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' \
    | jq '{source,tags,severities,nucleiArgs}' 2>/dev/null || true
fi

echo "OK — Wave 73 Nuclei template registry (not ProjectDiscovery Cloud SaaS)"
echo "    WEB_APP/NETWORK scans honor options.nucleiTags / tags / applicationId → Nuclei CLI args"
