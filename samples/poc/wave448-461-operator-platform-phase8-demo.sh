#!/usr/bin/env bash
# Waves 448–461 — Operator platform Phase 8
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
echo "== Wave 448–461 Operator platform Phase 8 @ ${BASE} =="

echo "-- 448 reference kit --"
curl -sS -X POST "${BASE}/api/v1/ops/reference-kit/self-check" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.referenceKitSelfCheck|{wave,passed,checkCount}' 2>/dev/null || true

echo "-- 449 air-gap kit --"
curl -sS -X POST "${BASE}/api/v1/ops/airgap-kit/completeness" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.airGapKitCompleteness|{wave,overallPercent,passed}' 2>/dev/null || true

echo "-- 450 audit export --"
curl -sS -X POST "${BASE}/api/v1/ops/audit-log/export" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"format":"ndjson"}' \
  | jq '.auditLogExport|{wave,eventCount,format}' 2>/dev/null || true

echo "-- 451 prometheus catalog --"
curl -sS -X POST "${BASE}/api/v1/ops/prometheus/catalog" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.prometheusMetricsCatalog|{wave,metricCount}' 2>/dev/null || true

echo "-- 452 rate-limit board --"
curl -sS -X POST "${BASE}/api/v1/ops/rate-limit/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.rateLimitAbuseBoard|{wave,passed,sensorCount}' 2>/dev/null || true

echo "-- 453 isolation probe --"
curl -sS -X POST "${BASE}/api/v1/ops/tenant-isolation/probe" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.tenantIsolationProbe|{wave,passed}' 2>/dev/null || true

echo "-- 454 capsule deepen --"
curl -sS -X POST "${BASE}/api/v1/ops/capsules/verify-batch/deepen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true,"local":true}' \
  | jq '.capsuleVerifyBatchDeepen|{wave,passed,count}' 2>/dev/null || true

echo "-- 455 golden-path SLA --"
curl -sS -X POST "${BASE}/api/v1/ops/golden-path/sla/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.goldenPathSlaBoard|{wave,passed,stepCount}' 2>/dev/null || true

echo "-- 456 week-ops calendar --"
curl -sS -X POST "${BASE}/api/v1/ops/week-ops/calendar/deepen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.weekOpsCalendarDeepen|{wave,eventCount}' 2>/dev/null || true

echo "-- 457 policy drift --"
curl -sS -X POST "${BASE}/api/v1/ops/policy-packs/drift" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.policyPackDrift|{wave,driftCount,passed}' 2>/dev/null || true

echo "-- 458 dedupe deepen --"
curl -sS -X POST "${BASE}/api/v1/ops/findings/dedupe/deepen" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.findingDedupeDeepen|{wave,mergeCandidates}' 2>/dev/null || true

echo "-- 459 board + 460 gate --"
curl -sS -X POST "${BASE}/api/v1/ops/operator/board" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":true}' \
  | jq '.operatorBoard|{wave,sensorCount,totalFailed}' 2>/dev/null || true

curl -sS -X POST "${BASE}/api/v1/compliance/eu/evidence-gap-gate/evaluate" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"failOn":["OPS","AIRGAP","ISOLATION","METRICS"],"maxGaps":999,"dryRun":true,"maxOperatorFails":999,"minOperatorSensors":1}' \
  | jq '.euEvidenceGate|{wave,passed,gapCount,failOn}' 2>/dev/null || true

echo "-- honest gaps --"
curl -sS "${BASE}/api/v1/cnapp/leadership/honest-gaps" "${HDR[@]}" \
  | jq '[.gaps[].code] | map(select(startswith("REFERENCE_KIT") or startswith("AIRGAP_KIT") or startswith("AUDIT_LOG") or startswith("PROMETHEUS") or startswith("RATE_LIMIT") or startswith("TENANT_ISOLATION") or startswith("CAPSULE_VERIFY") or startswith("GOLDEN_PATH_SLA") or startswith("WEEK_OPS_CALENDAR") or startswith("POLICY_PACK_DRIFT") or startswith("FINDING_DEDUPE") or startswith("OPERATOR_EVIDENCE") or startswith("EU_GATE_OPS")))' 2>/dev/null || true

echo "== done =="
