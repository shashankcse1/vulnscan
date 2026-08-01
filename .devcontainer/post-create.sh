#!/usr/bin/env bash
set -euo pipefail
cd /workspace
echo "VulnScan SSO lab ready."
echo "  Keycloak: http://localhost:8081 (admin/admin) realm=vulnscan"
echo "  Env: see deploy/keycloak/.env.sso"
echo "  Smoke: ./deploy/keycloak/smoke-oidc.sh (start server on :8080 first)"
