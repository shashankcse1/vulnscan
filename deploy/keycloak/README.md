# On-prem SSO (Keycloak)

Local IdP for VulnScan OIDC JWT Bearer + SAML ACS.

## Start IdP

```bash
docker compose up -d keycloak
# Admin console: http://localhost:8081  (admin / admin)
# Realm: vulnscan (imported from realm-vulnscan.json)
```

Test users:

| User | Password | Role |
|------|----------|------|
| `analyst` | `analyst` | ANALYST |
| `admin` | `admin` | ADMIN |

## Configure VulnScan (host)

```bash
set -a; source deploy/keycloak/.env.sso; set +a
# run server / CLI with those env vars
```

From inside compose (`--profile app`), issuer/JWKS use `http://keycloak:8080/...` (see root `docker-compose.yml`).

## OIDC smoke (password grant → API)

```bash
./deploy/keycloak/smoke-oidc.sh
```

Or manually:

```bash
TOKEN=$(curl -s -X POST 'http://localhost:8081/realms/vulnscan/protocol/openid-connect/token' \
  -d 'client_id=vulnscan-api' \
  -d 'grant_type=password' \
  -d 'username=analyst' \
  -d 'password=analyst' | jq -r .access_token)

curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/auth/sso | jq .
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/scanners | jq 'length'
```

## SAML

1. SP metadata: `GET http://localhost:8080/api/v1/auth/saml/metadata`
2. Keycloak client `urn:vulnscan:sp` ACS = `http://localhost:8080/api/v1/auth/saml/acs`
3. For production: disable `VULNSCAN_SAML_ALLOW_UNSIGNED` and set `VULNSCAN_SAML_CERT_PEM` to the realm RS256 cert (Realm settings → Keys → RS256 Certificate).

IdP-initiated SSO URL (after login):

`http://localhost:8081/realms/vulnscan/protocol/saml/clients/urn:vulnscan:sp`

## Dev Container

Open the repo in a Dev Container (`.devcontainer/devcontainer.json`) — Keycloak starts as a compose service; port 8081 is forwarded.
