# Dual-host air-gap sneakernet (Wave 219)

Staging host exports an Ed25519-signed catalog bundle, pins the session `keyId` as a trust root, and records a transfer receipt. Media carries `signed-bundle.json` + `trust-root.json` to the dark host, which registers the allowlisted root and imports. A mutated / non-allowlisted `keyId` must fail closed.

```bash
chmod +x ./run-dual-host.sh
STAGING_URL=http://localhost:8080 DARK_URL=http://localhost:8081 ./run-dual-host.sh
# same-host deny demo only:
./run-dual-host.sh
```

Not HSM / not Rekor / not a courier product — operator-run sneakernet cues only.

Offline capsule verify after export (Wave 234):

```bash
./samples/poc/capsule-verify.sh --local path/to/export.json
```
