package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EvidenceCapsuleEntity;
import com.vulnscan.core.entity.EvidenceCapsuleSyncRunEntity;
import com.vulnscan.core.entity.EvidenceSigningKeyEntity;
import com.vulnscan.core.repository.EvidenceCapsuleRepository;
import com.vulnscan.core.repository.EvidenceCapsuleSyncRunRepository;
import com.vulnscan.core.repository.EvidenceSigningKeyRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.BlindSpotCoverageService;
import com.vulnscan.engine.external.AirGapTrustRootService;
import com.vulnscan.engine.external.AirGapWarehouseService;
import com.vulnscan.engine.mssp.MsspEvidencePackService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 137 — signed auditor evidence capsules lite.
 * Cryptographically seal EU compliance / CRA / MSSP / blind-spot exports for offline audit.
 * Not eIDAS qualified signature SaaS / not full Notary/TSA product / not Stella Ops clone.
 */
@Service
public class SignedEvidenceCapsuleService {

    public static final String CUE =
            "Signed evidence capsules lite — not eIDAS qualified signature SaaS / not full Notary/TSA / not Stella Ops clone";
    public static final int CUSTODY_WAVE = 286;

    private static final String ENV_SIGNING_KEY = "VULNSCAN_EVIDENCE_SIGNING_KEY";
    private static final int PAYLOAD_JSON_MAX = 16000;

    private final EvidenceCapsuleRepository capsuleRepository;
    private final EvidenceSigningKeyRepository keyRepository;
    private final EvidenceCapsuleSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final TenantAccessGuard tenantAccessGuard;
    private final EuComplianceReadinessService euComplianceReadinessService;
    private final CraNis2EvidenceService craEvidenceService;
    private final MsspEvidencePackService msspEvidencePackService;
    private final BlindSpotCoverageService blindSpotCoverageService;
    private final CvdDisclosureService cvdDisclosureService;
    private final DoraRegisterOfInformationService doraRegisterOfInformationService;
    private final ObjectProvider<AirGapTrustRootService> airGapTrustProvider;
    private final ObjectProvider<AirGapWarehouseService> airGapWarehouseProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public SignedEvidenceCapsuleService(EvidenceCapsuleRepository capsuleRepository,
                                          EvidenceSigningKeyRepository keyRepository,
                                          EvidenceCapsuleSyncRunRepository syncRunRepository,
                                          AuditService auditService,
                                          TenantAccessGuard tenantAccessGuard,
                                          @Autowired(required = false) EuComplianceReadinessService euComplianceReadinessService,
                                          @Autowired(required = false) CraNis2EvidenceService craEvidenceService,
                                          @Autowired(required = false) MsspEvidencePackService msspEvidencePackService,
                                          @Autowired(required = false) BlindSpotCoverageService blindSpotCoverageService,
                                          @Autowired(required = false) CvdDisclosureService cvdDisclosureService,
                                          @Autowired(required = false) DoraRegisterOfInformationService doraRegisterOfInformationService,
                                          ObjectProvider<AirGapTrustRootService> airGapTrustProvider,
                                          ObjectProvider<AirGapWarehouseService> airGapWarehouseProvider) {
        this.capsuleRepository = capsuleRepository;
        this.keyRepository = keyRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.tenantAccessGuard = tenantAccessGuard;
        this.euComplianceReadinessService = euComplianceReadinessService;
        this.craEvidenceService = craEvidenceService;
        this.msspEvidencePackService = msspEvidencePackService;
        this.blindSpotCoverageService = blindSpotCoverageService;
        this.cvdDisclosureService = cvdDisclosureService;
        this.doraRegisterOfInformationService = doraRegisterOfInformationService;
        this.airGapTrustProvider = airGapTrustProvider;
        this.airGapWarehouseProvider = airGapWarehouseProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listKeys() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (EvidenceSigningKeyEntity k : keyRepository.findAllByOrderByCreatedAtDesc()) {
            items.add(keyView(k));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> ensureKey(UUID tenantId, String actor) {
        Optional<EvidenceSigningKeyEntity> existing = keyRepository.findFirstByActiveTrueOrderByCreatedAtDesc();
        if (existing.isPresent()) {
            Map<String, Object> out = keyView(existing.get());
            out.put("created", false);
            out.put("cue", CUE);
            return out;
        }

        String envSecret = System.getenv().getOrDefault(ENV_SIGNING_KEY, "").trim();
        EvidenceSigningKeyEntity key;
        if (!envSecret.isBlank()) {
            key = createHmacKey(envSecret);
        } else {
            key = createEd25519Key();
        }
        keyRepository.save(key);
        auditService.record("EVIDENCE_KEY_ENSURE", actor, "EvidenceSigningKey", key.getKeyId(),
                "alg=" + key.getAlg(), tenantId);

        Map<String, Object> out = keyView(key);
        out.put("created", true);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String capsuleType, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String typeFilter = normalizeFilter(capsuleType);
        String statusFilter = normalizeFilter(status);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EvidenceCapsuleEntity c : capsulesFor(tenantId)) {
            if (typeFilter != null && !typeFilter.equals(c.getCapsuleType())) continue;
            if (statusFilter != null && !statusFilter.equals(c.getStatus())) continue;
            items.add(capsuleView(c));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EvidenceCapsuleEntity> all = capsulesFor(tenantId);
        int sealed = 0, draft = 0, revoked = 0;
        Instant lastSealed = null;
        for (EvidenceCapsuleEntity c : all) {
            switch (c.getStatus()) {
                case "SEALED" -> {
                    sealed++;
                    if (lastSealed == null || (c.getSealedAt() != null && c.getSealedAt().isAfter(lastSealed))) {
                        lastSealed = c.getSealedAt();
                    }
                }
                case "REVOKED" -> revoked++;
                default -> draft++;
            }
        }
        Optional<EvidenceSigningKeyEntity> activeKey = keyRepository.findFirstByActiveTrueOrderByCreatedAtDesc();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("sealed", sealed);
        out.put("draft", draft);
        out.put("revoked", revoked);
        out.put("lastSealedAt", lastSealed == null ? null : lastSealed.toString());
        out.put("activeKey", activeKey.map(EvidenceSigningKeyEntity::getKeyId).orElse(null));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 137);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> seal(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String capsuleType = body == null || body.get("capsuleType") == null
                ? "EU_READINESS"
                : String.valueOf(body.get("capsuleType")).trim().toUpperCase(Locale.ROOT);
        String sourceId = body != null && body.get("sourceId") != null
                ? String.valueOf(body.get("sourceId")).trim() : null;

        EvidenceSigningKeyEntity key = keyRepository.findFirstByActiveTrueOrderByCreatedAtDesc()
                .orElseGet(() -> {
                    Map<String, Object> ensured = ensureKey(tenantId, actor);
                    return keyRepository.findByKeyId(String.valueOf(ensured.get("keyId")))
                            .orElseThrow(() -> new IllegalStateException("signing key unavailable"));
                });

        Map<String, Object> payload = inlinePayload(body);
        if (payload == null) {
            payload = buildPayload(capsuleType, tenantId, sourceId);
        }
        String payloadJson = toJson(payload);
        String payloadHash = sha256Hex(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signature = signPayload(payloadHash, key);
        String title = titleFor(capsuleType, payload);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldSeal", true);
            out.put("capsuleType", capsuleType);
            out.put("title", title);
            out.put("payloadHash", payloadHash);
            out.put("signatureAlg", key.getAlg());
            out.put("publicKeyId", key.getKeyId());
            out.put("cue", CUE);
            return out;
        }

        EvidenceCapsuleEntity cap = new EvidenceCapsuleEntity();
        cap.setId(UUID.randomUUID());
        cap.setTenantId(tenantId);
        cap.setRemoteId("cap-" + capsuleType.toLowerCase(Locale.ROOT) + "-" + Instant.now().getEpochSecond());
        cap.setCapsuleType(capsuleType);
        cap.setTitle(title);
        cap.setStatus("SEALED");
        cap.setPayloadHash(payloadHash);
        cap.setSignatureAlg(key.getAlg());
        cap.setSignatureBase64(signature);
        cap.setPublicKeyId(key.getKeyId());
        cap.setPayloadJson(truncatePayload(payloadJson));
        cap.setSource(sourceId == null ? "LIVE" : "MAPPED");
        cap.setSealedAt(Instant.now());
        cap.setCreatedAt(Instant.now());
        cap.setUpdatedAt(Instant.now());
        capsuleRepository.save(cap);

        auditService.record("EVIDENCE_CAPSULE_SEAL", actor, "EvidenceCapsule", cap.getId().toString(),
                "type=" + capsuleType + " hash=" + payloadHash.substring(0, 12), tenantId);

        Map<String, Object> out = capsuleView(cap);
        out.put("sealed", true);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> verify(Map<String, Object> body, UUID tenantId) {
        if (body == null) {
            throw new IllegalArgumentException("body required");
        }
        String capsuleIdStr = body.get("capsuleId") != null ? String.valueOf(body.get("capsuleId")) : null;
        if (capsuleIdStr != null && !capsuleIdStr.isBlank()) {
            UUID id = UUID.fromString(capsuleIdStr);
            EvidenceCapsuleEntity cap = capsuleRepository.findById(id)
                    .orElseThrow(() -> new IllegalArgumentException("capsule not found"));
            tenantAccessGuard.assertSameTenant(tenantId, cap.getTenantId());
            EvidenceSigningKeyEntity key = keyRepository.findByKeyId(cap.getPublicKeyId())
                    .orElseThrow(() -> new IllegalArgumentException("signing key not found"));
            boolean valid = verifySignature(cap.getPayloadHash(), cap.getSignatureBase64(), key);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("valid", valid);
            out.put("capsuleId", cap.getId().toString());
            out.put("payloadHash", cap.getPayloadHash());
            out.put("signatureAlg", cap.getSignatureAlg());
            out.put("publicKeyId", cap.getPublicKeyId());
            out.put("cue", CUE);
            return out;
        }

        String payloadHash = body.get("payloadHash") != null ? String.valueOf(body.get("payloadHash")) : null;
        String signature = body.get("signature") != null ? String.valueOf(body.get("signature"))
                : (body.get("signatureBase64") != null ? String.valueOf(body.get("signatureBase64")) : null);
        String publicKeyId = body.get("publicKeyId") != null ? String.valueOf(body.get("publicKeyId")) : null;
        String publicKeyPem = body.get("publicKeyPem") != null ? String.valueOf(body.get("publicKeyPem")) : null;

        // Wave 215 — offline sneakernet verify: payloadHash + signature + publicKeyPem (no DB key required).
        if (payloadHash != null && signature != null && publicKeyPem != null && !publicKeyPem.isBlank()) {
            boolean valid = verifySignatureWithPem(payloadHash, signature, publicKeyPem);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("valid", valid);
            out.put("payloadHash", payloadHash);
            out.put("publicKeyId", publicKeyId);
            out.put("mode", "offline-pem");
            out.put("wave", 215);
            out.put("cue", "Offline capsule verify lite — inline PEM, not HSM / not Rekor");
            return out;
        }

        if (payloadHash == null || signature == null || publicKeyId == null) {
            throw new IllegalArgumentException(
                    "capsuleId or payloadHash+signature+publicKeyId or payloadHash+signature+publicKeyPem required");
        }
        EvidenceSigningKeyEntity key = keyRepository.findByKeyId(publicKeyId)
                .orElseThrow(() -> new IllegalArgumentException("signing key not found"));
        boolean valid = verifySignature(payloadHash, signature, key);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", valid);
        out.put("payloadHash", payloadHash);
        out.put("publicKeyId", publicKeyId);
        out.put("mode", "db-key");
        out.put("wave", 215);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 286 — batch verify multiple capsules by id list. */
    @Transactional(readOnly = true)
    public Map<String, Object> verifyBatch(Map<String, Object> body, UUID tenantId) {
        if (body == null) throw new IllegalArgumentException("body required");
        List<String> ids = new ArrayList<>();
        if (body.get("ids") instanceof List<?> idList) {
            for (Object o : idList) ids.add(String.valueOf(o));
        } else if (body.get("capsules") instanceof List<?> capList) {
            for (Object o : capList) ids.add(String.valueOf(o));
        }
        if (ids.isEmpty()) throw new IllegalArgumentException("ids or capsules list required");

        List<Map<String, Object>> results = new ArrayList<>();
        int passCount = 0;
        for (String idStr : ids) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("capsuleId", idStr);
            try {
                UUID id = UUID.fromString(idStr);
                Map<String, Object> verified = verify(Map.of("capsuleId", id.toString()), tenantId);
                boolean valid = Boolean.TRUE.equals(verified.get("valid"));
                row.put("valid", valid);
                row.put("payloadHash", verified.get("payloadHash"));
                row.put("signatureAlg", verified.get("signatureAlg"));
                if (valid) passCount++;
            } catch (Exception e) {
                row.put("valid", false);
                row.put("error", e.getMessage() == null ? "verify failed" : e.getMessage());
            }
            results.add(row);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", results.size());
        out.put("passCount", passCount);
        out.put("results", results);
        out.put("wave", CUSTODY_WAVE);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 286 — custody chain steps for a sealed capsule (soft-fail missing integrations). */
    @Transactional(readOnly = true)
    public Map<String, Object> custody(UUID id, UUID tenantId) {
        EvidenceCapsuleEntity cap = capsuleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("capsule not found"));
        tenantAccessGuard.assertSameTenant(tenantId, cap.getTenantId());

        List<Map<String, Object>> steps = new ArrayList<>();
        steps.add(custodyStep("SEALED", true, Map.of(
                "status", cap.getStatus(),
                "capsuleType", cap.getCapsuleType(),
                "payloadHash", cap.getPayloadHash(),
                "sealedAt", cap.getSealedAt() == null ? null : cap.getSealedAt().toString(),
                "publicKeyId", cap.getPublicKeyId())));

        String exportHash = null;
        boolean exportAvailable = false;
        try {
            Map<String, Object> exported = exportCapsule(id, tenantId);
            exportHash = exported.get("payloadHash") == null ? null : String.valueOf(exported.get("payloadHash"));
            exportAvailable = exportHash != null;
            steps.add(custodyStep("EXPORT", exportAvailable, Map.of(
                    "hash", exportHash,
                    "format", exported.get("format"))));
        } catch (Exception e) {
            steps.add(custodyStep("EXPORT", false, Map.of("error", e.getMessage())));
        }

        AirGapTrustRootService trust = airGapTrustProvider.getIfAvailable();
        if (trust != null) {
            try {
                Map<String, Object> receipts = trust.summary(tenantId);
                steps.add(custodyStep("RECEIPT", true, Map.of(
                        "receipts", receipts.get("receipts"),
                        "activeTrustRoots", receipts.get("active"))));
            } catch (Exception e) {
                steps.add(custodyStep("RECEIPT", false, Map.of("error", e.getMessage())));
            }
        } else {
            steps.add(custodyStep("RECEIPT", false, Map.of("cue", "AirGapTrustRootService not available")));
        }

        AirGapWarehouseService warehouse = airGapWarehouseProvider.getIfAvailable();
        if (warehouse != null) {
            try {
                Map<String, Object> wh = warehouse.list(tenantId, 5);
                steps.add(custodyStep("WAREHOUSE", true, Map.of(
                        "count", wh.get("count"),
                        "items", wh.get("items"))));
            } catch (Exception e) {
                steps.add(custodyStep("WAREHOUSE", false, Map.of("error", e.getMessage())));
            }
        } else {
            steps.add(custodyStep("WAREHOUSE", false, Map.of("cue", "AirGapWarehouseService not available")));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capsuleId", id.toString());
        out.put("remoteId", cap.getRemoteId());
        out.put("steps", steps);
        out.put("exportHash", exportHash);
        out.put("wave", CUSTODY_WAVE);
        out.put("cue", "Capsule custody chain lite — not Rekor / not HSM");
        return out;
    }

    private static Map<String, Object> custodyStep(String phase, boolean available, Map<String, Object> detail) {
        Map<String, Object> step = new LinkedHashMap<>();
        step.put("phase", phase);
        step.put("available", available);
        step.put("detail", detail);
        return step;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportCapsule(UUID id, UUID tenantId) {
        EvidenceCapsuleEntity cap = capsuleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("capsule not found"));
        tenantAccessGuard.assertSameTenant(tenantId, cap.getTenantId());
        EvidenceSigningKeyEntity key = keyRepository.findByKeyId(cap.getPublicKeyId())
                .orElseThrow(() -> new IllegalArgumentException("signing key not found"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("capsule", capsuleView(cap));
        out.put("payloadHash", cap.getPayloadHash());
        out.put("signature", cap.getSignatureBase64());
        out.put("signatureAlg", cap.getSignatureAlg());
        out.put("publicKeyId", cap.getPublicKeyId());
        if ("ED25519".equals(key.getAlg())) {
            out.put("publicKeyPem", key.getPublicKeyPem());
        } else {
            out.put("secretFingerprint", key.getSecretFingerprint());
        }
        out.put("format", "EVIDENCE_CAPSULE_SNEAKERNET");
        out.put("wave", 137);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        ensureKey(tenantId, actor);
        int sealedCount = 0;
        if (forceSeed && !dryRun) {
            sealedCount += seedCapsule("EU_READINESS", "lab-eu-readiness", tenantId, actor);
            sealedCount += seedCapsule("CRA", "lab-cra-evidence", tenantId, actor);
            if (sealedCount < 2) {
                sealedCount += seedCapsule("MSSP", "lab-mssp-evidence", tenantId, actor);
            }
        }

        EvidenceCapsuleSyncRunEntity run = new EvidenceCapsuleSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(forceSeed ? "capsules-forceSeed" : "capsules-sync");
        run.setDryRun(dryRun);
        run.setSealed(sealedCount);
        run.setDetail("sealed=" + sealedCount + (forceSeed ? " forceSeed" : ""));
        run.setActor(actor);
        if (!dryRun) syncRunRepository.save(run);

        auditService.record("EVIDENCE_CAPSULE_SYNC", actor, "EvidenceCapsuleSyncRun", run.getId().toString(),
                "sealed=" + sealedCount, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", run.getMode());
        out.put("dryRun", dryRun);
        out.put("sealed", sealedCount);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> keyResult = ensureKey(tenantId, actor);

        Map<String, Object> sealResult = Map.of("skipped", true);
        if (!dryRun) {
            sealResult = seal(Map.of("capsuleType", "FULL", "dryRun", false), tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", keyResult);
        out.put("seal", sealResult);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Optional<EvidenceSigningKeyEntity> activeKey = keyRepository.findFirstByActiveTrueOrderByCreatedAtDesc();
        List<EvidenceCapsuleEntity> all = capsulesFor(tenantId);
        long sealedCount = all.stream().filter(c -> "SEALED".equals(c.getStatus())).count();
        Instant lastSealed = null;
        for (EvidenceCapsuleEntity c : all) {
            if ("SEALED".equals(c.getStatus()) && c.getSealedAt() != null) {
                if (lastSealed == null || c.getSealedAt().isAfter(lastSealed)) {
                    lastSealed = c.getSealedAt();
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("keysActive", activeKey.isPresent());
        out.put("activeKeyId", activeKey.map(EvidenceSigningKeyEntity::getKeyId).orElse(null));
        out.put("activeKeyAlg", activeKey.map(EvidenceSigningKeyEntity::getAlg).orElse(null));
        out.put("sealedCount", sealedCount);
        out.put("lastSealedAt", lastSealed == null ? null : lastSealed.toString());
        out.put("wave", 137);
        out.put("cue", CUE);
        return out;
    }

    // --- crypto ---

    private EvidenceSigningKeyEntity createEd25519Key() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("Ed25519");
            KeyPair pair = gen.generateKeyPair();
            String pubPem = toPublicKeyPem(pair.getPublic());
            String privB64 = Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded());
            String keyId = "ed25519-" + UUID.randomUUID().toString().substring(0, 8);

            EvidenceSigningKeyEntity key = new EvidenceSigningKeyEntity();
            key.setId(UUID.randomUUID());
            key.setKeyId(keyId);
            key.setAlg("ED25519");
            key.setPublicKeyPem(pubPem);
            key.setKeyMaterial(privB64);
            key.setActive(true);
            key.setCreatedAt(Instant.now());
            return key;
        } catch (Exception e) {
            throw new IllegalStateException("Ed25519 key generation failed: " + e.getMessage(), e);
        }
    }

    private EvidenceSigningKeyEntity createHmacKey(String secret) {
        String fingerprint = sha256Hex(secret.getBytes(StandardCharsets.UTF_8)).substring(0, 16);
        String keyId = "hmac-" + fingerprint;

        EvidenceSigningKeyEntity key = new EvidenceSigningKeyEntity();
        key.setId(UUID.randomUUID());
        key.setKeyId(keyId);
        key.setAlg("HMAC_SHA256");
        key.setSecretFingerprint(fingerprint);
        key.setKeyMaterial(secret);
        key.setActive(true);
        key.setCreatedAt(Instant.now());
        return key;
    }

    private String signPayload(String payloadHash, EvidenceSigningKeyEntity key) {
        byte[] hashBytes = hexToBytes(payloadHash);
        if ("HMAC_SHA256".equals(key.getAlg())) {
            return hmacSign(key.getKeyMaterial(), hashBytes);
        }
        return ed25519Sign(key.getKeyMaterial(), hashBytes);
    }

    private boolean verifySignature(String payloadHash, String signatureB64, EvidenceSigningKeyEntity key) {
        try {
            byte[] hashBytes = hexToBytes(payloadHash);
            byte[] sigBytes = Base64.getDecoder().decode(signatureB64);
            if ("HMAC_SHA256".equals(key.getAlg())) {
                String expected = hmacSign(key.getKeyMaterial(), hashBytes);
                return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                        signatureB64.getBytes(StandardCharsets.UTF_8));
            }
            PublicKey pub = parsePublicKey(key.getPublicKeyPem());
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(pub);
            sig.update(hashBytes);
            return sig.verify(sigBytes);
        } catch (Exception e) {
            return false;
        }
    }

    /** Wave 215 — verify Ed25519 signature using an exported publicKeyPem (air-gapped laptop). */
    private boolean verifySignatureWithPem(String payloadHash, String signatureB64, String publicKeyPem) {
        try {
            byte[] hashBytes = hexToBytes(payloadHash);
            byte[] sigBytes = Base64.getDecoder().decode(signatureB64);
            PublicKey pub = parsePublicKey(publicKeyPem);
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(pub);
            sig.update(hashBytes);
            return sig.verify(sigBytes);
        } catch (Exception e) {
            return false;
        }
    }

    private String ed25519Sign(String privateKeyB64, byte[] data) {
        try {
            byte[] pkcs8 = Base64.getDecoder().decode(privateKeyB64);
            PrivateKey priv = KeyFactory.getInstance("Ed25519")
                    .generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(priv);
            sig.update(data);
            return Base64.getEncoder().encodeToString(sig.sign());
        } catch (Exception e) {
            throw new IllegalStateException("Ed25519 sign failed: " + e.getMessage(), e);
        }
    }

    private String hmacSign(String secret, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(data));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC sign failed: " + e.getMessage(), e);
        }
    }

    private static PublicKey parsePublicKey(String pem) throws Exception {
        String b64 = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] encoded = Base64.getDecoder().decode(b64);
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded));
    }

    private static String toPublicKeyPem(PublicKey publicKey) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                .encodeToString(publicKey.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----";
    }

    private static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] hexToBytes(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    // --- payload builders ---

    private Map<String, Object> buildPayload(String capsuleType, UUID tenantId, String sourceId) {
        return switch (capsuleType) {
            case "EU_READINESS" -> buildEuReadinessPayload(tenantId);
            case "CRA" -> buildCraPayload(tenantId);
            case "MSSP" -> buildMsspPayload(tenantId);
            case "BLIND_SPOT" -> buildBlindSpotPayload(tenantId);
            case "CVD" -> buildCvdPayload(tenantId);
            case "DORA" -> buildDoraPayload(tenantId);
            case "FULL" -> buildFullPayload(tenantId);
            case "ALERT" -> seedPayload("ALERT");
            default -> seedPayload(capsuleType);
        };
    }

    private Map<String, Object> buildEuReadinessPayload(UUID tenantId) {
        if (euComplianceReadinessService != null) {
            Map<String, Object> exp = euComplianceReadinessService.export(tenantId);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("format", "EVIDENCE_CAPSULE_EU_READINESS");
            out.put("wave", 137);
            out.put("source", exp);
            out.put("cue", CUE);
            return out;
        }
        return seedPayload("EU_READINESS");
    }

    private Map<String, Object> buildFullPayload(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_FULL");
        out.put("wave", 137);
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        if (euComplianceReadinessService != null) {
            out.put("euReadiness", euComplianceReadinessService.export(tenantId));
        }
        if (craEvidenceService != null) {
            out.put("craReadiness", craEvidenceService.readiness(tenantId));
        }
        if (msspEvidencePackService != null) {
            out.put("msspReadiness", msspEvidencePackService.readiness(tenantId));
        }
        if (blindSpotCoverageService != null) {
            out.put("blindSpot", blindSpotCoverageService.exportAuditor(tenantId));
        }
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> buildCraPayload(UUID tenantId) {
        if (craEvidenceService != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("format", "EVIDENCE_CAPSULE_CRA");
            out.put("wave", 137);
            out.put("source", craEvidenceService.readiness(tenantId));
            out.put("cue", CUE);
            return out;
        }
        return seedPayload("CRA");
    }

    private Map<String, Object> buildMsspPayload(UUID tenantId) {
        if (msspEvidencePackService != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("format", "EVIDENCE_CAPSULE_MSSP");
            out.put("wave", 137);
            out.put("source", msspEvidencePackService.readiness(tenantId));
            out.put("cue", CUE);
            return out;
        }
        return seedPayload("MSSP");
    }

    private Map<String, Object> buildBlindSpotPayload(UUID tenantId) {
        if (blindSpotCoverageService != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("format", "EVIDENCE_CAPSULE_BLIND_SPOT");
            out.put("wave", 137);
            out.put("source", blindSpotCoverageService.exportAuditor(tenantId));
            out.put("cue", CUE);
            return out;
        }
        return seedPayload("BLIND_SPOT");
    }

    private Map<String, Object> buildCvdPayload(UUID tenantId) {
        if (cvdDisclosureService != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("format", "EVIDENCE_CAPSULE_CVD");
            out.put("wave", 137);
            out.put("source", cvdDisclosureService.readiness(tenantId));
            out.put("cue", CUE);
            return out;
        }
        return seedPayload("CVD");
    }

    private Map<String, Object> buildDoraPayload(UUID tenantId) {
        if (doraRegisterOfInformationService != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("format", "EVIDENCE_CAPSULE_DORA");
            out.put("wave", 137);
            out.put("source", doraRegisterOfInformationService.readiness(tenantId));
            out.put("cue", CUE);
            return out;
        }
        return seedPayload("DORA");
    }

    private Map<String, Object> seedPayload(String capsuleType) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_SEED");
        out.put("wave", 137);
        out.put("capsuleType", capsuleType);
        out.put("generatedAt", Instant.now().toString());
        out.put("modules", List.of(
                Map.of("code", capsuleType, "status", "READY", "scorePercent", 72.0)));
        out.put("cue", CUE);
        return out;
    }

    private int seedCapsule(String capsuleType, String remoteId, UUID tenantId, String actor) {
        if (capsuleRepository.findByTenantIdAndRemoteId(tenantId, remoteId).isPresent()) {
            return 0;
        }
        EvidenceSigningKeyEntity key = keyRepository.findFirstByActiveTrueOrderByCreatedAtDesc()
                .orElseThrow(() -> new IllegalStateException("signing key unavailable"));
        Map<String, Object> payload = buildPayload(capsuleType, tenantId, null);
        String payloadJson = toJson(payload);
        String payloadHash = sha256Hex(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signature = signPayload(payloadHash, key);

        EvidenceCapsuleEntity cap = new EvidenceCapsuleEntity();
        cap.setId(UUID.randomUUID());
        cap.setTenantId(tenantId);
        cap.setRemoteId(remoteId);
        cap.setCapsuleType(capsuleType);
        cap.setTitle(titleFor(capsuleType, payload));
        cap.setStatus("SEALED");
        cap.setPayloadHash(payloadHash);
        cap.setSignatureAlg(key.getAlg());
        cap.setSignatureBase64(signature);
        cap.setPublicKeyId(key.getKeyId());
        cap.setPayloadJson(truncatePayload(payloadJson));
        cap.setSource("SEED");
        cap.setSealedAt(Instant.now());
        cap.setCreatedAt(Instant.now());
        cap.setUpdatedAt(Instant.now());
        capsuleRepository.save(cap);
        auditService.record("EVIDENCE_CAPSULE_SEED", actor, "EvidenceCapsule", cap.getId().toString(),
                "type=" + capsuleType + " remoteId=" + remoteId, tenantId);
        return 1;
    }

    // --- views ---

    private Map<String, Object> keyView(EvidenceSigningKeyEntity k) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", k.getId().toString());
        m.put("keyId", k.getKeyId());
        m.put("alg", k.getAlg());
        if ("ED25519".equals(k.getAlg())) {
            m.put("publicKeyPem", k.getPublicKeyPem());
        } else {
            m.put("secretFingerprint", k.getSecretFingerprint());
        }
        m.put("active", k.isActive());
        m.put("createdAt", k.getCreatedAt().toString());
        return m;
    }

    private Map<String, Object> capsuleView(EvidenceCapsuleEntity c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.getId().toString());
        m.put("remoteId", c.getRemoteId());
        m.put("capsuleType", c.getCapsuleType());
        m.put("title", c.getTitle());
        m.put("status", c.getStatus());
        m.put("payloadHash", c.getPayloadHash());
        m.put("signatureAlg", c.getSignatureAlg());
        m.put("signatureBase64", c.getSignatureBase64());
        m.put("publicKeyId", c.getPublicKeyId());
        m.put("payloadTruncated", c.getPayloadJson() != null && c.getPayloadJson().length() >= PAYLOAD_JSON_MAX);
        m.put("source", c.getSource());
        m.put("sealedAt", c.getSealedAt() == null ? null : c.getSealedAt().toString());
        m.put("createdAt", c.getCreatedAt().toString());
        return m;
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<Map<String, Object>> items = new ArrayList<>();
        List<EvidenceCapsuleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        for (EvidenceCapsuleSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("sealed", r.getSealed());
            m.put("createdAt", r.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= limit) break;
        }
        return items;
    }

    private List<EvidenceCapsuleEntity> capsulesFor(UUID tenantId) {
        return tenantId == null
                ? capsuleRepository.findAllByOrderByCreatedAtDesc()
                : capsuleRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private String titleFor(String capsuleType, Map<String, Object> payload) {
        return "Signed " + capsuleType.replace('_', ' ') + " evidence capsule";
    }

    private String toJson(Object obj) {
        try {
            return mapper.writeValueAsString(obj);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("JSON serialize failed", e);
        }
    }

    private String truncatePayload(String json) {
        if (json.length() <= PAYLOAD_JSON_MAX) return json;
        return json.substring(0, PAYLOAD_JSON_MAX);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> inlinePayload(Map<String, Object> body) {
        if (body == null || !(body.get("payload") instanceof Map<?, ?> inline)) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : inline.entrySet()) {
            out.put(String.valueOf(e.getKey()), e.getValue());
        }
        return out;
    }

    private static String normalizeFilter(String v) {
        if (v == null || v.isBlank()) return null;
        return v.trim().toUpperCase(Locale.ROOT);
    }
}
