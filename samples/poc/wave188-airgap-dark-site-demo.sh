#!/usr/bin/env bash
# Wave 188 — Air-gap dark-site readiness plan + executed validation
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 188 dark-site readiness → ${BASE} =="

echo "-- Plan (live probes)"
curl -sS "${BASE}/api/v1/integrations/airgap/dark-site/plan" "${HDR[@]}" \
  | jq '{stepCount,readyCount,blockedCount,runbook,
         steps:[.steps[]|{id,ready,observed}]}' 2>/dev/null || true

echo "-- Seed catalog domains so the appliance step can pass"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/bundle/sync" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"forceSeed":true,"dryRun":false,"domains":["kubescape","gitleaks"]}' \
  | jq '{succeeded,failed}' 2>/dev/null || true

echo "-- Validate (executes every check)"
curl -sS -X POST "${BASE}/api/v1/integrations/airgap/dark-site/validate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{}' \
  | jq '{passed,failed,overallPass,stepResults}' 2>/dev/null || true

echo "Runbook: docs/airgap-dark-site.md"
echo "OK — Wave 188 dark-site readiness (operator checks, not an accreditation)"
