#!/usr/bin/env bash
# Smoke: Keycloak password grant → VulnScan API with Bearer JWT.
set -euo pipefail

KEYCLOAK="${KEYCLOAK_URL:-http://localhost:8081}"
VULNSCAN="${VULNSCAN_URL:-http://localhost:8080}"
REALM="${KEYCLOAK_REALM:-vulnscan}"
CLIENT="${OIDC_CLIENT_ID:-vulnscan-api}"
USER="${OIDC_USERNAME:-analyst}"
PASS="${OIDC_PASSWORD:-analyst}"

echo "Waiting for Keycloak at ${KEYCLOAK} ..."
for i in $(seq 1 60); do
  if curl -sf "${KEYCLOAK}/realms/${REALM}" >/dev/null; then
    break
  fi
  sleep 2
  if [[ "$i" -eq 60 ]]; then
    echo "Keycloak not ready" >&2
    exit 1
  fi
done

echo "Fetching access token for ${USER} ..."
TOKEN=$(curl -sf -X POST "${KEYCLOAK}/realms/${REALM}/protocol/openid-connect/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "client_id=${CLIENT}" \
  -d 'grant_type=password' \
  -d "username=${USER}" \
  -d "password=${PASS}" | sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

if [[ -z "${TOKEN}" ]]; then
  echo "Failed to obtain access_token" >&2
  exit 1
fi
echo "Token length: ${#TOKEN}"

echo "GET ${VULNSCAN}/api/v1/auth/sso"
curl -sf -H "Authorization: Bearer ${TOKEN}" "${VULNSCAN}/api/v1/auth/sso" | head -c 500
echo

echo "GET ${VULNSCAN}/api/v1/scanners (auth via OIDC)"
COUNT=$(curl -sf -H "Authorization: Bearer ${TOKEN}" "${VULNSCAN}/api/v1/scanners" | sed 's/[^[]//g' | wc -c | tr -d ' ')
# crude: non-empty JSON array
BODY=$(curl -sf -H "Authorization: Bearer ${TOKEN}" "${VULNSCAN}/api/v1/scanners")
echo "${BODY}" | head -c 120
echo
if [[ "${BODY}" != \[* ]]; then
  echo "Expected scanners JSON array" >&2
  exit 1
fi
echo "OIDC smoke OK"
