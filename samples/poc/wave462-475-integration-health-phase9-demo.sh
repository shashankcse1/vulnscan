#!/usr/bin/env bash
# Waves 462–475 — Integration health Phase 9
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 462–475 Integration health Phase 9 @ ${BASE} =="

echo "-- 462 connectors --"
curl -sS -X POST "${BASE}/api/v1/ops/connectors/health" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.connectorHealth|{wave,passed,degradedOrDown}' 2>/dev/null || true

echo "-- 463 retention --"
curl -sS -X POST "${BASE}/api/v1/ops/evidence-retention/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.evidenceRetention|{wave,policyCount}' 2>/dev/null || true

echo "-- 464 capabilities --"
curl -sS -X POST "${BASE}/api/v1/ops/capabilities/matrix" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.capabilityMatrix|{wave,enabledCount}' 2>/dev/null || true

echo "-- 465 DR runbook --"
curl -sS -X POST "${BASE}/api/v1/ops/dr/runbook" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.drRunbook|{wave,stepCount}' 2>/dev/null || true

echo "-- 466 secrets rotation --"
curl -sS -X POST "${BASE}/api/v1/ops/secrets/rotation/checklist" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.secretsRotation|{wave,dueCount,passed}' 2>/dev/null || true

echo "-- 467 RBAC matrix --"
curl -sS -X POST "${BASE}/api/v1/ops/rbac/matrix/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.rbacMatrix|{wave,rowCount}' 2>/dev/null || true

echo "-- 468 config drift --"
curl -sS -X POST "${BASE}/api/v1/ops/config/drift" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.configDrift|{wave,driftCount,passed}' 2>/dev/null || true

echo "-- 469 self-scan CVE --"
curl -sS -X POST "${BASE}/api/v1/ops/self-scan/cve/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.selfScanCveBoard|{wave,passed,count}' 2>/dev/null || true

echo "-- 470 shipped licenses --"
curl -sS -X POST "${BASE}/api/v1/ops/shipped-oss/licenses" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.shippedOssLicenses|{wave,passed}' 2>/dev/null || true

echo "-- 471 support bundle --"
curl -sS -X POST "${BASE}/api/v1/ops/support-bundle/generate" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.supportBundle|{wave,artifactCount}' 2>/dev/null || true

echo "-- 472 upgrade readiness --"
curl -sS -X POST "${BASE}/api/v1/ops/upgrade/readiness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.upgradeReadiness|{wave,passed}' 2>/dev/null || true

echo "-- 473 board + 474 gate --"
curl -sS -X POST "${BASE}/api/v1/ops/integration-health/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.integrationHealthBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["CONNECTOR","RETENTION","RBAC","UPGRADE"],"maxGaps":999,"dryRun":true,"maxIntegrationFails":999,"minIntegrationSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("CONNECTOR_") or startswith("EVIDENCE_RETENTION") or startswith("CAPABILITY_") or startswith("DR_RUNBOOK") or startswith("SECRETS_ROTATION") or startswith("RBAC_MATRIX") or startswith("CONFIG_DRIFT") or startswith("SELF_SCAN") or startswith("SHIPPED_OSS") or startswith("SUPPORT_BUNDLE") or startswith("UPGRADE_READINESS") or startswith("INTEGRATION_HEALTH") or startswith("EU_GATE_CONNECTOR")))' 2>/dev/null || true

echo "== done =="
