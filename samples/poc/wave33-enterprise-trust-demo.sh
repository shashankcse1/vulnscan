#!/usr/bin/env bash
# Wave 33 — enterprise trust: HMAC webhooks, access controls, dual-control, retention, tenant export
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
if [[ -n "${VULNSCAN_API_KEY:-}" ]]; then
  HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
fi

echo "== Wave 33 enterprise trust → ${BASE} =="

echo "-- Access controls"
curl -sS "${BASE}/api/v1/admin/access-controls" "${HDR[@]}" \
  | jq '{allowlistArmed,allowedCidrCount,apiRateLimitPerMinute,suppressionDualControl,retention,cue}' 2>/dev/null || true

echo "-- Webhook config (HMAC / retries)"
curl -sS "${BASE}/api/v1/webhooks/config" "${HDR[@]}" \
  | jq '{urlConfigured,hmacEnabled,maxRetries,maskedHost,cue}' 2>/dev/null || true

echo "-- Dual-control suppression (PENDING if VULNSCAN_SUPPRESSION_REQUIRE_APPROVAL=true)"
curl -sS -X POST "${BASE}/api/v1/suppressions" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d '{"fingerprint":"wave33-demo-fp","reason":"enterprise demo","reasonCode":"FALSE_POSITIVE"}' \
  | jq '{id,fingerprint,status,reasonCode}' 2>/dev/null || true

echo "-- Retention dry-run"
curl -sS -X POST "${BASE}/api/v1/admin/retention/purge?dryRun=true" "${HDR[@]}" \
  | jq '{dryRun,findingsDeleted,auditDeleted,scansDeleted,cue}' 2>/dev/null || true

echo "-- Prometheus (Wave 32, still enterprise ops)"
curl -sS "${BASE}/actuator/prometheus" "${HDR[@]}" | head -n 8 || true

echo "Env knobs: VULNSCAN_WEBHOOK_SECRET · VULNSCAN_ALLOWED_CIDRS · VULNSCAN_API_RATE_LIMIT"
echo "           VULNSCAN_SUPPRESSION_REQUIRE_APPROVAL · VULNSCAN_RETENTION_*_DAYS"
echo "UI: Settings → Enterprise access controls · Schedules → Approve/Reject"
echo "OK — Wave 33 enterprise trust pack"
