package com.vulnscan.engine.external;

import com.vulnscan.core.entity.AirGapTransferReceiptEntity;
import com.vulnscan.core.entity.AirGapTrustRootEntity;
import com.vulnscan.core.repository.AirGapTransferReceiptRepository;
import com.vulnscan.core.repository.AirGapTrustRootRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 210 — durable air-gap operator trust roots + sneakernet transfer receipts.
 * Not an HSM / not Sigstore Rekor / not commercial code-signing SaaS.
 */
@Service
public class AirGapTrustRootService {

    public static final String CUE =
            "Air-gap operator trust roots lite — durable allowlist for signed sneakernet imports; not HSM / not Rekor";

    private final AirGapTrustRootRepository trustRootRepository;
    private final AirGapTransferReceiptRepository receiptRepository;
    private final AuditService auditService;
    private final ObjectProvider<AirGapSignedBundleService> signedBundleProvider;
    private final ObjectProvider<AirGapWarehouseService> warehouseProvider;

    public AirGapTrustRootService(AirGapTrustRootRepository trustRootRepository,
                                  AirGapTransferReceiptRepository receiptRepository,
                                  AuditService auditService,
                                  ObjectProvider<AirGapSignedBundleService> signedBundleProvider,
                                  ObjectProvider<AirGapWarehouseService> warehouseProvider) {
        this.trustRootRepository = trustRootRepository;
        this.receiptRepository = receiptRepository;
        this.auditService = auditService;
        this.signedBundleProvider = signedBundleProvider;
        this.warehouseProvider = warehouseProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>();
        for (AirGapTrustRootEntity r : rootsFor(tenantId)) {
            items.add(rootView(r));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 210);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<AirGapTrustRootEntity> roots = rootsFor(tenantId);
        int active = 0;
        for (AirGapTrustRootEntity r : roots) {
            if ("ACTIVE".equals(r.getStatus())) active++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", roots.size());
        out.put("active", active);
        out.put("receipts", receiptsFor(tenantId).size());
        out.put("wave", 210);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> register(Map<String, Object> body, UUID tenantId, String actor) {
        String keyId = str(body, "keyId");
        String pem = str(body, "publicKeyPem");
        if (keyId == null || keyId.isBlank()) throw new IllegalArgumentException("keyId is required");
        if (pem == null || pem.isBlank()) throw new IllegalArgumentException("publicKeyPem is required");

        AirGapTrustRootEntity existing = findActive(tenantId, keyId).orElse(null);
        AirGapTrustRootEntity row = existing == null ? new AirGapTrustRootEntity() : existing;
        if (row.getId() == null) {
            row.setId(UUID.randomUUID());
            row.setCreatedAt(Instant.now());
        }
        row.setTenantId(tenantId);
        row.setKeyId(keyId.trim());
        row.setPublicKeyPem(pem.trim());
        row.setLabel(str(body, "label"));
        row.setStatus("ACTIVE");
        row.setDetail(str(body, "detail"));
        row.setActor(actor);
        trustRootRepository.save(row);
        auditService.record("AIRGAP_TRUST_ROOT_REGISTER", actor, "AirGapTrustRoot",
                row.getId().toString(), "keyId=" + keyId, tenantId);

        Map<String, Object> out = rootView(row);
        out.put("registered", true);
        out.put("wave", 210);
        out.put("cue", CUE);
        return out;
    }

    /** Register the current session signing public key as an ACTIVE trust root. */
    @Transactional
    public Map<String, Object> pinSession(UUID tenantId, String actor) {
        AirGapSignedBundleService signed = signedBundleProvider.getIfAvailable();
        if (signed == null) throw new IllegalStateException("AirGapSignedBundleService unavailable");
        Map<String, Object> exported = signed.exportSigned(tenantId, actor);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keyId", exported.get("keyId"));
        body.put("publicKeyPem", exported.get("publicKeyPem"));
        body.put("label", "session-pin");
        body.put("detail", "Pinned from export-signed bundleId=" + exported.get("bundleId"));
        Map<String, Object> registered = register(body, tenantId, actor);
        registered.put("exportBundleId", exported.get("bundleId"));
        registered.put("manifestHash", exported.get("manifestHash"));
        return registered;
    }

    @Transactional(readOnly = true)
    public boolean isAllowed(UUID tenantId, String keyId) {
        List<AirGapTrustRootEntity> active = activeRoots(tenantId);
        if (active.isEmpty()) return true; // no roots configured → legacy session-key mode
        if (keyId == null || keyId.isBlank()) return false;
        return findActive(tenantId, keyId).isPresent()
                || active.stream().anyMatch(r -> keyId.equals(r.getKeyId()));
    }

    @Transactional(readOnly = true)
    public Optional<String> resolvePem(UUID tenantId, String keyId) {
        return findActive(tenantId, keyId).map(AirGapTrustRootEntity::getPublicKeyPem);
    }

    @Transactional
    public Map<String, Object> recordTransfer(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceExport = body == null || body.get("forceExport") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceExport")));

        AirGapSignedBundleService signed = signedBundleProvider.getIfAvailable();
        if (signed == null) throw new IllegalStateException("AirGapSignedBundleService unavailable");

        Map<String, Object> exported;
        if (forceExport) {
            exported = signed.exportSigned(tenantId, actor);
            // Ensure the export key is allowlisted for dark-site re-import.
            register(Map.of(
                    "keyId", String.valueOf(exported.get("keyId")),
                    "publicKeyPem", String.valueOf(exported.get("publicKeyPem")),
                    "label", "transfer-auto",
                    "detail", "Auto-pinned during transfer receipt"), tenantId, actor);
        } else {
            exported = Map.of(
                    "manifestHash", str(body, "manifestHash"),
                    "keyId", str(body, "keyId"),
                    "bundleId", str(body, "bundleId"));
        }

        String manifestHash = String.valueOf(exported.get("manifestHash"));
        if (manifestHash == null || manifestHash.isBlank() || "null".equals(manifestHash)) {
            throw new IllegalArgumentException("manifestHash required");
        }

        UUID warehouseId = null;
        AirGapWarehouseService warehouse = warehouseProvider.getIfAvailable();
        if (!dryRun && warehouse != null && forceExport) {
            try {
                Map<String, Object> stored = warehouse.store(tenantId, actor);
                Object wid = stored.get("entryId") != null ? stored.get("entryId") : stored.get("id");
                if (wid != null) {
                    warehouseId = UUID.fromString(String.valueOf(wid));
                }
            } catch (Exception ignored) { }
        }

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldRecord", true);
            out.put("manifestHash", manifestHash);
            out.put("keyId", exported.get("keyId"));
            out.put("wave", 210);
            out.put("cue", "Transfer receipt dry-run — set dryRun:false to persist");
            return out;
        }

        AirGapTransferReceiptEntity receipt = new AirGapTransferReceiptEntity();
        receipt.setId(UUID.randomUUID());
        receipt.setTenantId(tenantId);
        receipt.setManifestHash(manifestHash);
        receipt.setKeyId(exported.get("keyId") == null ? null : String.valueOf(exported.get("keyId")));
        if (exported.get("bundleId") != null) {
            try { receipt.setExportBundleId(UUID.fromString(String.valueOf(exported.get("bundleId")))); }
            catch (Exception ignored) { }
        }
        receipt.setWarehouseId(warehouseId);
        receipt.setStatus("RECORDED");
        receipt.setDetail("export→warehouse sneakernet receipt");
        receipt.setActor(actor);
        receipt.setCreatedAt(Instant.now());
        receiptRepository.save(receipt);
        auditService.record("AIRGAP_TRANSFER_RECEIPT", actor, "AirGapTransferReceipt",
                receipt.getId().toString(), "hash=" + manifestHash, tenantId);

        Map<String, Object> out = receiptView(receipt);
        out.put("recorded", true);
        out.put("wave", 210);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> receipts(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>();
        for (AirGapTransferReceiptEntity r : receiptsFor(tenantId)) {
            items.add(receiptView(r));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 210);
        out.put("cue", CUE);
        return out;
    }

    private Optional<AirGapTrustRootEntity> findActive(UUID tenantId, String keyId) {
        if (keyId == null) return Optional.empty();
        if (tenantId != null) {
            Optional<AirGapTrustRootEntity> hit =
                    trustRootRepository.findByTenantIdAndKeyIdAndStatus(tenantId, keyId, "ACTIVE");
            if (hit.isPresent()) return hit;
        }
        for (AirGapTrustRootEntity r : rootsFor(tenantId)) {
            if ("ACTIVE".equals(r.getStatus()) && keyId.equals(r.getKeyId())) return Optional.of(r);
        }
        return Optional.empty();
    }

    private List<AirGapTrustRootEntity> activeRoots(UUID tenantId) {
        if (tenantId == null) {
            List<AirGapTrustRootEntity> all = trustRootRepository.findAllByOrderByCreatedAtDesc();
            return all.stream().filter(r -> "ACTIVE".equals(r.getStatus())).toList();
        }
        return trustRootRepository.findByTenantIdAndStatusOrderByCreatedAtDesc(tenantId, "ACTIVE");
    }

    private List<AirGapTrustRootEntity> rootsFor(UUID tenantId) {
        if (tenantId == null) return trustRootRepository.findAllByOrderByCreatedAtDesc();
        return trustRootRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<AirGapTransferReceiptEntity> receiptsFor(UUID tenantId) {
        if (tenantId == null) return receiptRepository.findAllByOrderByCreatedAtDesc();
        return receiptRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private static Map<String, Object> rootView(AirGapTrustRootEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("keyId", r.getKeyId());
        m.put("publicKeyPem", r.getPublicKeyPem());
        m.put("label", r.getLabel());
        m.put("status", r.getStatus());
        m.put("detail", r.getDetail());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> receiptView(AirGapTransferReceiptEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("manifestHash", r.getManifestHash());
        m.put("keyId", r.getKeyId());
        m.put("exportBundleId", r.getExportBundleId() == null ? null : r.getExportBundleId().toString());
        m.put("warehouseId", r.getWarehouseId() == null ? null : r.getWarehouseId().toString());
        m.put("status", r.getStatus());
        m.put("detail", r.getDetail());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        return m;
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String v = String.valueOf(body.get(key)).trim();
        return v.isEmpty() || "null".equalsIgnoreCase(v) ? null : v;
    }
}
