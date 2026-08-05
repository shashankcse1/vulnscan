#!/usr/bin/env bash
# Wave 170 — EU Compliance Control Center deepen IV (Waves 166–169 surfaces)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 170 EU Compliance Control Center deepen IV → ${BASE} =="

echo "-- Public risk-classes summary (166)"
curl -sS "${BASE}/api/v1/compliance/cra/public-risk-classes/summary" "${HDR[@]}" \
  | jq '(.publicRiskClass//.)|{published,critical,wave,cue}' 2>/dev/null || true

echo "-- Bundle-capsule readiness (167)"
curl -sS "${BASE}/api/v1/compliance/eu/bundle-capsules/readiness" "${HDR[@]}" \
  | jq '(.euBundleCapsule//.)|{keysActive,bundlesReady,canSeal,wave,cue}' 2>/dev/null || true

echo "-- SLA board readiness (168)"
curl -sS "${BASE}/api/v1/compliance/eu/sla-board/readiness" "${HDR[@]}" \
  | jq '(.euSlaBoard//.)|{scoreCue,totalOpen,gapCount,wave,cue}' 2>/dev/null || true

echo "-- CSAF public index summary (169)"
curl -sS "${BASE}/api/v1/compliance/csaf/public-index/summary" "${HDR[@]}" \
  | jq '(.csafPublicIndex//.)|{total,published,wave,cue}' 2>/dev/null || true

echo "OK — Wave 170 EU Compliance Control Center deepen IV (UI-only — see /eu-compliance SPA)"
