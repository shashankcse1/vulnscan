#!/usr/bin/env bash
# Wave 226/234 — sneakernet capsule verify
# Usage:
#   ./samples/poc/capsule-verify.sh                 # seal+export then server offline-pem verify
#   ./samples/poc/capsule-verify.sh export.json     # server verify from file
#   ./samples/poc/capsule-verify.sh --local export.json   # pure local Ed25519 (no HTTP)
set -euo pipefail
BASE="${VULNSCAN_URL:-http://localhost:8080}"
HDR=()
[[ -n "${VULNSCAN_API_KEY:-}" ]] && HDR+=(-H "X-API-Key: ${VULNSCAN_API_KEY}")

LOCAL=0
FILE=""
for arg in "$@"; do
  case "$arg" in
    --local) LOCAL=1 ;;
    *) FILE="$arg" ;;
  esac
done

verify_local() {
  local f="$1"
  python3 - "$f" <<'PY'
import base64, json, sys
from pathlib import Path
try:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    print("cryptography package required for --local (pip install cryptography)", file=sys.stderr)
    sys.exit(2)

raw = json.loads(Path(sys.argv[1]).read_text())
cap = raw.get("capsules") if isinstance(raw.get("capsules"), dict) else raw
payload_hash = cap.get("payloadHash")
sig_b64 = cap.get("signature") or cap.get("signatureBase64")
pem = cap.get("publicKeyPem")
if not payload_hash or not sig_b64 or not pem:
    print("export missing payloadHash/signature/publicKeyPem", file=sys.stderr)
    sys.exit(1)
digest = bytes.fromhex(payload_hash)
if len(digest) != 32:
    print("payloadHash must be 32-byte hex SHA-256", file=sys.stderr)
    sys.exit(1)
pub = load_pem_public_key(pem.encode("utf-8"))
if not isinstance(pub, Ed25519PublicKey):
    print("public key is not Ed25519", file=sys.stderr)
    sys.exit(1)
sig = base64.b64decode(sig_b64)
try:
    pub.verify(sig, digest)
    print(json.dumps({"valid": True, "mode": "local-pem", "wave": 234, "cue": "Pure-local Ed25519 verify — not HSM / not Rekor"}))
except Exception as e:
    print(json.dumps({"valid": False, "mode": "local-pem", "wave": 234, "error": str(e)}))
    sys.exit(1)
PY
}

if [[ -z "${FILE}" ]]; then
  if [[ "${LOCAL}" -eq 1 ]]; then
    echo "--local requires an export JSON file" >&2
    exit 1
  fi
  echo "== seal+export then offline-pem verify @ ${BASE} =="
  curl -sS -X POST "${BASE}/api/v1/compliance/capsules/keys/ensure" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{}' >/dev/null || true
  SEAL="$(curl -sS -X POST "${BASE}/api/v1/compliance/capsules/seal" "${HDR[@]}" \
    -H 'Content-Type: application/json' -d '{"capsuleType":"EU_READINESS","dryRun":false}')"
  CID="$(echo "${SEAL}" | jq -r '.capsules.id // empty')"
  [[ -n "${CID}" ]] || { echo "seal failed: ${SEAL}" >&2; exit 1; }
  EXP="$(curl -sS "${BASE}/api/v1/compliance/capsules/${CID}/export" "${HDR[@]}")"
  TMP="$(mktemp)"
  echo "${EXP}" | jq '.capsules // .' > "${TMP}"
  FILE="${TMP}"
  echo " exported capsule ${CID}"
fi

[[ -f "${FILE}" ]] || { echo "missing file: ${FILE}" >&2; exit 1; }

if [[ "${LOCAL}" -eq 1 ]]; then
  echo "-- local Ed25519 verify (no HTTP) --"
  verify_local "${FILE}"
  exit 0
fi

BODY="$(jq '{
  payloadHash: (.payloadHash // .capsules.payloadHash),
  signature: (.signature // .signatureBase64 // .capsules.signature),
  publicKeyPem: (.publicKeyPem // .capsules.publicKeyPem)
}' "${FILE}")"
echo "${BODY}" | jq -e '.payloadHash and .signature and .publicKeyPem' >/dev/null \
  || { echo "export missing payloadHash/signature/publicKeyPem" >&2; exit 1; }

echo "-- POST /capsules/verify (mode=offline-pem) --"
curl -sS -X POST "${BASE}/api/v1/compliance/capsules/verify" "${HDR[@]}" \
  -H 'Content-Type: application/json' -d "${BODY}" \
  | jq '(.capsules // .) | {valid,mode,wave,cue}'
