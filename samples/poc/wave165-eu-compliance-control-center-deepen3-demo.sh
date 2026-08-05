#!/usr/bin/env bash
# Wave 165 — EU Compliance Control Center deepen III (Waves 161–164 surfaces)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 165 EU Compliance Control Center deepen III → ${BASE} =="

echo "-- EU readiness (control center root)"
curl -sS "${BASE}/api/v1/compliance/eu/readiness" "${HDR[@]}" \
  | jq '(.euCompliance//.)|{scorePercent,grade,gapCount}' 2>/dev/null || true

echo "-- Wave 161 risk-class summary"
curl -sS "${BASE}/api/v1/compliance/cra/risk-classes/summary" "${HDR[@]}" \
  | jq '(.craRiskClass//.)|{total,active,critical,wave,cue}' 2>/dev/null || true

echo "-- Wave 162 CVD triage summary"
curl -sS "${BASE}/api/v1/compliance/cvd/intake/triage/summary" "${HDR[@]}" \
  | jq '(.cvdTriage//.)|{total,pending,spam,wave,cue}' 2>/dev/null || true

echo "-- Wave 163 DORA capsule summary"
curl -sS "${BASE}/api/v1/compliance/dora/supervisory-capsules/summary" "${HDR[@]}" \
  | jq '(.doraCapsule//.)|{total,linked,wave,cue}' 2>/dev/null || true

echo "-- Wave 164 auditor bundle summary"
curl -sS "${BASE}/api/v1/compliance/eu/bundles/summary" "${HDR[@]}" \
  | jq '(.euBundle//.)|{total,ready,exported,wave,cue}' 2>/dev/null || true

echo "OK — Wave 165 EU Compliance Control Center deepen III (UI at /eu-compliance — not full GRC suite)"
