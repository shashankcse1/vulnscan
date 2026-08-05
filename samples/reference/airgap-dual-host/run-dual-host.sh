#!/usr/bin/env bash
# Wave 219 — dual-host air-gap sneakernet kit (staging → media → dark + deny)
#
# Usage:
#   STAGING_URL=http://localhost:8080 DARK_URL=http://localhost:8081 ./run-dual-host.sh
# Optional: VULNSCAN_API_KEY (shared), MEDIA_DIR=/tmp/vulnscan-airgap-media
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
STAGING_URL="${STAGING_URL:-${VULNSCAN_URL:-http://localhost:8080}}"
DARK_URL="${DARK_URL:-}"
MEDIA_DIR="${MEDIA_DIR:-${ROOT}/.media}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")
mkdir -p "${MEDIA_DIR}"

echo "== Dual-host air-gap kit =="
echo " staging=${STAGING_URL}"
echo " dark=${DARK_URL:-"(same host deny-demo only)"}"
echo " media=${MEDIA_DIR}"

echo "-- 1) staging: export-signed + pin trust root + transfer receipt --"
EXPORT_JSON="${MEDIA_DIR}/signed-bundle.json"
curl -sS -X POST "${STAGING_URL}/api/v1/integrations/airgap/bundle/export-signed" "${HDR[@]}" \
  > "${EXPORT_JSON}"
jq -e '.manifestHash and .signature and .publicKeyPem and .keyId' "${EXPORT_JSON}" >/dev/null
KEY_ID="$(jq -r '.keyId' "${EXPORT_JSON}")"
MANIFEST_HASH="$(jq -r '.manifestHash' "${EXPORT_JSON}")"
echo " exported keyId=${KEY_ID} hash=${MANIFEST_HASH:0:16}…"

PIN="$(curl -sS -X POST "${STAGING_URL}/api/v1/integrations/airgap/trust-roots/pin-session" "${HDR[@]}")"
echo "${PIN}" | jq -c '{keyId,registered,manifestHash}' 2>/dev/null || echo "${PIN}" | head -c 200

RECEIPT="$(curl -sS -X POST "${STAGING_URL}/api/v1/integrations/airgap/transfer-receipts" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d '{"dryRun":false,"forceExport":true}')"
echo "${RECEIPT}" | jq -c '{recorded,manifestHash,warehouseId}' 2>/dev/null || true

# Persist allowlisted PEM for the dark host to register explicitly
jq '{keyId,publicKeyPem,label:"staging-session"}' "${EXPORT_JSON}" > "${MEDIA_DIR}/trust-root.json"
echo " media written: signed-bundle.json + trust-root.json"

if [[ -n "${DARK_URL}" && "${DARK_URL}" != "${STAGING_URL}" ]]; then
  echo "-- 2) dark: register allowlisted trust root, then import-signed --"
  curl -sS -X POST "${DARK_URL}/api/v1/integrations/airgap/trust-roots" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d @"${MEDIA_DIR}/trust-root.json" \
    | jq -c '{keyId,registered,active}' 2>/dev/null || true

  IMPORT_BODY="$(jq '{manifest,signature,publicKeyPem,keyId}' "${EXPORT_JSON}")"
  curl -sS -X POST "${DARK_URL}/api/v1/integrations/airgap/bundle/import-signed" "${HDR[@]}" \
    -H 'Content-Type: application/json' \
    -d "${IMPORT_BODY}" \
    | jq -c '{verified,manifestHash,keyId,domainCount}' 2>/dev/null || true
else
  echo "-- 2) dark host not set — skipping cross-host import (pin+receipt done on staging) --"
fi

echo "-- 3) deny demo: non-allowlisted keyId must fail closed --"
DENY_BODY="$(jq --arg kid "deadbeefdeadbeefdeadbeefdeadbeef" \
  '.keyId=$kid | .publicKeyPem="-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA000000000000000000000000000000000000000000000=\n-----END PUBLIC KEY-----"' \
  "${EXPORT_JSON}")"
DENY_TARGET="${DARK_URL:-$STAGING_URL}"
# Ensure at least one trust root exists so allowlist mode is on
curl -sS -X POST "${DENY_TARGET}/api/v1/integrations/airgap/trust-roots/pin-session" "${HDR[@]}" >/dev/null || true
set +e
DENY_CODE="$(curl -sS -o "${MEDIA_DIR}/deny-response.json" -w '%{http_code}' \
  -X POST "${DENY_TARGET}/api/v1/integrations/airgap/bundle/import-signed" "${HDR[@]}" \
  -H 'Content-Type: application/json' \
  -d "${DENY_BODY}")"
set -e
echo " deny HTTP ${DENY_CODE} (expect 4xx)"
jq -c '{message,error,status}' "${MEDIA_DIR}/deny-response.json" 2>/dev/null \
  || head -c 300 "${MEDIA_DIR}/deny-response.json"; echo
if [[ "${DENY_CODE}" =~ ^2 ]]; then
  echo "FAIL: non-allowlisted import unexpectedly succeeded" >&2
  exit 1
fi
echo "OK: dual-host kit completed (export + pin/receipt + deny closed)"
