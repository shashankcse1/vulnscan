#!/usr/bin/env bash
# Wave 86 — Semgrep App project / policy catalog sync lite
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 86 Semgrep App sync → ${BASE} =="

echo "-- Sync projects (forceSeed lab / live SEMGREP_APP_* when set)"
curl -sS -X POST "${BASE}/api/v1/integrations/semgrep/projects/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- Sync policies"
curl -sS -X POST "${BASE}/api/v1/integrations/semgrep/policies/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false}' \
  | jq '{mode,upserted,checked,cue}' 2>/dev/null || true

echo "-- List / search projects"
curl -sS "${BASE}/api/v1/integrations/semgrep/projects?q=acme&limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,remoteId,deployment,bound})}' 2>/dev/null || true

echo "-- List policies"
curl -sS "${BASE}/api/v1/integrations/semgrep/policies?limit=10" "${HDR[@]}" \
  | jq '{count,items:(.items//[])|map({name,configs,pulled})}' 2>/dev/null || true

echo "-- Summary"
curl -sS "${BASE}/api/v1/integrations/semgrep/projects/summary" "${HDR[@]}" \
  | jq '{projects,bound,policies,policiesPulled,seedSource,liveSource,cue}' 2>/dev/null || true

FIRST=$(curl -sS "${BASE}/api/v1/integrations/semgrep/projects?limit=1" "${HDR[@]}" \
  | jq -r '.items[0].id // empty')
if [[ -n "$FIRST" ]]; then
  echo "-- Bind first project → local application"
  curl -sS -X POST "${BASE}/api/v1/integrations/semgrep/projects/${FIRST}/bind" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d '{"autoCreate":true}' \
    | jq '{name,applicationId,bound,cue}' 2>/dev/null || true
fi

echo "-- Pull-mapped (upsert local Semgrep rulesets + optional app bind)"
curl -sS -X POST "${BASE}/api/v1/integrations/semgrep/pull-mapped" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"dryRun":false,"forceSeed":true,"limit":5,"bindApps":true}' \
  | jq '{pulled,bound,considered,items:(.items//[])|map({name,localRulesetId,error}),cue}' 2>/dev/null || true

echo "OK — Wave 86 Semgrep App catalog sync lite (not full Semgrep App / Cloud SaaS)"
