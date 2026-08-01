#!/usr/bin/env bash
# Wave 19 — Forty Pack smoke demo
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
KEY="${VULNSCAN_API_KEY:-}"
HDR=()
if [[ -n "$KEY" ]]; then HDR=(-H "X-API-Key: $KEY"); fi

echo "== Forty Pack brief =="
curl -fsS "${HDR[@]}" "$BASE/api/v1/cnapp/forty/brief" | head -c 2000
echo
echo
echo "== Sample capabilities =="
for p in \
  /api/v1/cnapp/forty/cloud/open-security-groups \
  /api/v1/cnapp/forty/identity/mfa-absent-admins \
  /api/v1/cnapp/forty/appsec/public-secrets \
  /api/v1/cnapp/forty/program/next-best-actions
do
  echo "-- $p"
  curl -fsS "${HDR[@]}" "$BASE$p?limit=5" | head -c 400
  echo
done
echo "Open UI: $BASE/forty"
