package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AirGapSignedBundleEntity;
import com.vulnscan.core.entity.AirGapSignedBundleSyncRunEntity;
import com.vulnscan.core.repository.AirGapSignedBundleRepository;
import com.vulnscan.core.repository.AirGapSignedBundleSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Wave 186 — Ed25519-signed air-gap catalog bundles.
 *
 * <p>The manifest hash covers the canonical (key-sorted, domain-sorted) JSON encoding of the
 * catalog domain rows only, so a sneakernet transfer can be verified even when transport
 * metadata (export timestamp, tenant) differs. The signing key is a per-process session key —
 * this is a bundle-integrity kit, not an HSM / commercial code-signing service.
 */
@Service
public class AirGapSignedBundleService {

    private static final String CUE =
            "Ed25519-signed air-gap bundle — session key integrity kit, not an HSM / code-signing SaaS";
    private static final String ALGORITHM = "ED25519";
    private static final String JCA_NAME = "Ed25519";

    private final AirGapCatalogApplianceService appliance;
    private final AirGapSignedBundleRepository bundleRepository;
    private final AirGapSignedBundleSyncRunRepository runRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper;
    private final ObjectProvider<AirGapTrustRootService> trustRootProvider;

    private final Object keyLock = new Object();
    private volatile KeyPair sessionKeyPair;
    private volatile String sessionKeyId;
    private volatile String sessionPublicKeyPem;

    public AirGapSignedBundleService(AirGapCatalogApplianceService appliance,
                                     AirGapSignedBundleRepository bundleRepository,
                                     AirGapSignedBundleSyncRunRepository runRepository,
                                     AuditService auditService,
                                     ObjectMapper mapper,
                                     ObjectProvider<AirGapTrustRootService> trustRootProvider) {
        this.appliance = appliance;
        this.bundleRepository = bundleRepository;
        this.runRepository = runRepository;
        this.auditService = auditService;
        this.mapper = mapper;
        this.trustRootProvider = trustRootProvider;
    }

    @Transactional
    public Map<String, Object> exportSigned(UUID tenantId, String actor) {
        Map<String, Object> manifest = new LinkedHashMap<>(appliance.exportManifest(tenantId));
        List<Map<String, Object>> domains = sortedDomains(manifest.get("domains"));
        manifest.put("domains", domains);
        manifest.put("domainCount", domains.size());

        byte[] canonical = canonicalJson(domains).getBytes(StandardCharsets.UTF_8);
        byte[] digest = sha256(canonical);
        String manifestHash = hex(digest);
        String signature = Base64.getEncoder().encodeToString(sign(digest));

        AirGapSignedBundleEntity row = new AirGapSignedBundleEntity();
        row.setId(UUID.randomUUID());
        row.setTenantId(tenantId);
        row.setManifestHash(manifestHash);
        row.setSignature(signature);
        row.setAlgorithm(ALGORITHM);
        row.setKeyId(keyId());
        row.setPublicKeyPem(publicKeyPem());
        row.setDomainCount(domains.size());
        row.setManifestJson(truncate(writeJson(manifest), 16000));
        row.setDetail("canonical domains bytes=" + canonical.length);
        row.setCreatedAt(Instant.now());
        bundleRepository.save(row);

        recordRun(tenantId, "export-signed", false, 1, 0,
                "hash=" + manifestHash + " domains=" + domains.size(), actor);
        auditService.record("AIRGAP_BUNDLE_EXPORT_SIGNED", actor, "AirGapSignedBundle",
                row.getId().toString(), "hash=" + manifestHash + " keyId=" + row.getKeyId(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("bundleId", row.getId().toString());
        out.put("manifest", manifest);
        out.put("manifestHash", manifestHash);
        out.put("signature", signature);
        out.put("algorithm", ALGORITHM);
        out.put("keyId", row.getKeyId());
        out.put("publicKeyPem", row.getPublicKeyPem());
        out.put("domainCount", domains.size());
        out.put("wave", 186);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> importSigned(Map<String, Object> body, UUID tenantId, String actor) {
        VerifiedBundle verified = verifyBundle(body, tenantId, actor);

        Map<String, Object> importBody = new LinkedHashMap<>();
        importBody.put("domains", verified.domains());
        if (body.get("forceSeed") != null) importBody.put("forceSeed", body.get("forceSeed"));
        Map<String, Object> imported = appliance.importManifest(importBody, tenantId, actor);

        recordRun(tenantId, "import-signed", false, 1, 0,
                "verified hash=" + verified.manifestHash() + " domains=" + verified.domains().size(), actor);
        auditService.record("AIRGAP_BUNDLE_IMPORT_SIGNED", actor, "AirGapSignedBundle", null,
                "verified hash=" + verified.manifestHash() + " domains=" + verified.domains().size(), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("verified", true);
        out.put("manifestHash", verified.manifestHash());
        out.put("algorithm", ALGORITHM);
        out.put("keyId", verified.keyId());
        out.put("domainCount", verified.domains().size());
        out.put("imported", imported);
        out.put("wave", 186);
        out.put("cue", CUE);
        return out;
    }

    /** Verify a signed bundle without applying it — used by the warehouse rollback dry-run. */
    @Transactional
    public Map<String, Object> verifySigned(Map<String, Object> body, UUID tenantId) {
        VerifiedBundle verified = verifyBundle(body, tenantId, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("verified", true);
        out.put("manifestHash", verified.manifestHash());
        out.put("algorithm", ALGORITHM);
        out.put("keyId", verified.keyId());
        out.put("domainCount", verified.domains().size());
        out.put("wave", 186);
        out.put("cue", CUE);
        return out;
    }

    private VerifiedBundle verifyBundle(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("manifest and signature are required");
        Object manifestRaw = body.get("manifest");
        if (!(manifestRaw instanceof Map<?, ?> manifestMap)) {
            throw new IllegalArgumentException("manifest is required");
        }
        String signature = str(body.get("signature"));
        if (signature == null || signature.isBlank()) {
            throw new IllegalArgumentException("signature is required");
        }
        String keyId = str(body.get("keyId"));
        String publicKeyPem = str(body.get("publicKeyPem"));
        // Wave 210 — when trust roots are registered, imports must use an allowlisted keyId.
        AirGapTrustRootService trust = trustRootProvider.getIfAvailable();
        if (trust != null && !trust.isAllowed(tenantId, keyId)) {
            auditService.record("AIRGAP_BUNDLE_IMPORT_REJECTED", actor, "AirGapSignedBundle", null,
                    "keyId not in trust-root allowlist keyId=" + (keyId == null ? "?" : keyId), tenantId);
            throw new IllegalArgumentException("keyId not in air-gap trust-root allowlist — register via /trust-roots");
        }
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            if (trust != null && keyId != null) {
                publicKeyPem = trust.resolvePem(tenantId, keyId).orElse(null);
            }
        }
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            publicKeyPem = lookupPublicKey(tenantId, keyId);
        }
        if (publicKeyPem == null || publicKeyPem.isBlank()) {
            throw new IllegalArgumentException("publicKeyPem is required (no stored key for keyId="
                    + (keyId == null ? "?" : keyId) + ")");
        }

        List<Map<String, Object>> domains = sortedDomains(manifestMap.get("domains"));
        byte[] digest = sha256(canonicalJson(domains).getBytes(StandardCharsets.UTF_8));
        String manifestHash = hex(digest);

        boolean verified;
        try {
            verified = verify(digest, Base64.getDecoder().decode(signature.trim()), publicKeyPem);
        } catch (IllegalArgumentException e) {
            verified = false;
        }
        if (!verified) {
            auditService.record("AIRGAP_BUNDLE_IMPORT_REJECTED", actor, "AirGapSignedBundle", null,
                    "signature verification failed hash=" + manifestHash, tenantId);
            throw new IllegalArgumentException("signature verification failed");
        }
        return new VerifiedBundle(domains, manifestHash, keyId == null || keyId.isBlank() ? keyId() : keyId);
    }

    private record VerifiedBundle(List<Map<String, Object>> domains, String manifestHash, String keyId) {
    }

    @Transactional(readOnly = true)
    public Map<String, Object> recentBundles(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 50));
        List<AirGapSignedBundleEntity> rows = tenantId == null
                ? bundleRepository.findAllByOrderByCreatedAtDesc()
                : bundleRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (AirGapSignedBundleEntity e : rows) {
            if (items.size() >= lim) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", e.getId().toString());
            row.put("manifestHash", e.getManifestHash());
            row.put("algorithm", e.getAlgorithm());
            row.put("keyId", e.getKeyId());
            row.put("domainCount", e.getDomainCount());
            row.put("createdAt", e.getCreatedAt().toString());
            items.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 186);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 188 — dark-site probe: proves the signing pipeline can produce and verify a signature. */
    public Map<String, Object> selfTestSigning() {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            byte[] probe = sha256(("airgap-signing-selftest:" + Instant.now()).getBytes(StandardCharsets.UTF_8));
            byte[] sig = sign(probe);
            boolean ok = verify(probe, sig, publicKeyPem());
            out.put("ok", ok);
            out.put("keyId", keyId());
            out.put("algorithm", ALGORITHM);
            out.put("detail", ok
                    ? "Ed25519 sign+verify round-trip passed (sigBytes=" + sig.length + ")"
                    : "Ed25519 verify returned false");
        } catch (Exception e) {
            out.put("ok", false);
            out.put("detail", "signing unavailable: " + rootMessage(e));
        }
        return out;
    }

    public String keyId() {
        ensureKeys();
        return sessionKeyId;
    }

    public String publicKeyPem() {
        ensureKeys();
        return sessionPublicKeyPem;
    }

    // ---- crypto ----

    private void ensureKeys() {
        if (sessionKeyPair != null) return;
        synchronized (keyLock) {
            if (sessionKeyPair != null) return;
            try {
                KeyPair kp = KeyPairGenerator.getInstance(JCA_NAME).generateKeyPair();
                byte[] encoded = kp.getPublic().getEncoded();
                sessionKeyId = hex(sha256(encoded)).substring(0, 32);
                sessionPublicKeyPem = toPem(encoded);
                sessionKeyPair = kp;
            } catch (Exception e) {
                throw new IllegalStateException("Ed25519 keypair generation failed: " + rootMessage(e), e);
            }
        }
    }

    private byte[] sign(byte[] payload) {
        ensureKeys();
        try {
            Signature signer = Signature.getInstance(JCA_NAME);
            signer.initSign((PrivateKey) sessionKeyPair.getPrivate());
            signer.update(payload);
            return signer.sign();
        } catch (Exception e) {
            throw new IllegalStateException("Ed25519 signing failed: " + rootMessage(e), e);
        }
    }

    private boolean verify(byte[] payload, byte[] signature, String publicKeyPem) {
        try {
            PublicKey key = fromPem(publicKeyPem);
            Signature verifier = Signature.getInstance(JCA_NAME);
            verifier.initVerify(key);
            verifier.update(payload);
            return verifier.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    private static String toPem(byte[] x509Encoded) {
        String b64 = Base64.getEncoder().encodeToString(x509Encoded);
        StringBuilder sb = new StringBuilder("-----BEGIN PUBLIC KEY-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(b64.length(), i + 64)).append('\n');
        }
        return sb.append("-----END PUBLIC KEY-----\n").toString();
    }

    private static PublicKey fromPem(String pem) throws Exception {
        String body = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(body);
        return KeyFactory.getInstance(JCA_NAME).generatePublic(new X509EncodedKeySpec(der));
    }

    private static byte[] sha256(byte[] payload) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(payload);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        return sb.toString();
    }

    // ---- canonicalisation ----

    /**
     * Deterministic JSON encoding: object keys sorted, no insignificant whitespace. Two peers that
     * round-trip the same manifest through JSON therefore hash to the same bytes regardless of the
     * key order their serialiser happened to emit.
     */
    public static String canonicalJson(Object node) {
        StringBuilder sb = new StringBuilder();
        writeCanonical(node, sb);
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> sortedDomains(Object raw) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) out.add(new LinkedHashMap<>((Map<String, Object>) m));
            }
        }
        out.sort(Comparator.comparing(m -> m.get("domain") == null ? "" : String.valueOf(m.get("domain"))));
        return out;
    }

    private static void writeCanonical(Object node, StringBuilder sb) {
        if (node == null) {
            sb.append("null");
        } else if (node instanceof Map<?, ?> map) {
            Map<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> e : map.entrySet()) sorted.put(String.valueOf(e.getKey()), e.getValue());
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeCanonicalString(e.getKey(), sb);
                sb.append(':');
                writeCanonical(e.getValue(), sb);
            }
            sb.append('}');
        } else if (node instanceof Iterable<?> items) {
            sb.append('[');
            boolean first = true;
            for (Object item : items) {
                if (!first) sb.append(',');
                first = false;
                writeCanonical(item, sb);
            }
            sb.append(']');
        } else if (node instanceof Boolean b) {
            sb.append(b.booleanValue());
        } else if (node instanceof Number n) {
            writeCanonicalNumber(n, sb);
        } else {
            writeCanonicalString(String.valueOf(node), sb);
        }
    }

    private static void writeCanonicalNumber(Number n, StringBuilder sb) {
        double d = n.doubleValue();
        if (d == Math.rint(d) && !Double.isInfinite(d) && Math.abs(d) < 1e15) {
            sb.append(n.longValue());
        } else {
            sb.append(d);
        }
    }

    private static void writeCanonicalString(String value, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    // ---- helpers ----

    private String lookupPublicKey(UUID tenantId, String keyId) {
        List<AirGapSignedBundleEntity> rows = tenantId == null
                ? bundleRepository.findAllByOrderByCreatedAtDesc()
                : bundleRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        for (AirGapSignedBundleEntity e : rows) {
            if (e.getPublicKeyPem() == null || e.getPublicKeyPem().isBlank()) continue;
            if (keyId == null || keyId.isBlank() || keyId.equals(e.getKeyId())) {
                return e.getPublicKeyPem();
            }
        }
        return null;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int succeeded, int failed,
                           String detail, String actor) {
        AirGapSignedBundleSyncRunEntity run = new AirGapSignedBundleSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setSucceeded(succeeded);
        run.setFailed(failed);
        run.setDetail(truncate(detail, 1000));
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        runRepository.save(run);
    }

    private String writeJson(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String str(Object v) {
        return v == null ? null : String.valueOf(v);
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static String rootMessage(Throwable e) {
        return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    }
}
