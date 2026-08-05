package com.vulnscan.engine.external;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AirGapWarehouseEntryEntity;
import com.vulnscan.core.repository.AirGapWarehouseEntryRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 189 — local filesystem warehouse for signed air-gap bundles.
 *
 * <p>Every stored bundle is a real signed JSON file on disk; rollback re-imports the previously
 * active file through {@link AirGapSignedBundleService#importSigned} so the Ed25519 signature is
 * re-verified before the older catalog state is reapplied. Local disk only — not a cloud blob store.
 */
@Service
public class AirGapWarehouseService {

    private static final String CUE =
            "Local signed-bundle warehouse — filesystem retention + rollback, not a cloud blob store";

    private final AirGapSignedBundleService signedBundles;
    private final AirGapWarehouseEntryRepository entryRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper;
    private final String warehouseDir;

    public AirGapWarehouseService(AirGapSignedBundleService signedBundles,
                                  AirGapWarehouseEntryRepository entryRepository,
                                  AuditService auditService,
                                  ObjectMapper mapper,
                                  @Value("${vulnscan.airgap.warehouse-dir:${java.io.tmpdir}/vulnscan-airgap-warehouse}")
                                  String warehouseDir) {
        this.signedBundles = signedBundles;
        this.entryRepository = entryRepository;
        this.auditService = auditService;
        this.mapper = mapper;
        this.warehouseDir = warehouseDir;
    }

    @Transactional
    public Map<String, Object> store(UUID tenantId, String actor) {
        Map<String, Object> signed = signedBundles.exportSigned(tenantId, actor);
        String manifestHash = String.valueOf(signed.get("manifestHash"));
        int domainCount = num(signed.get("domainCount"));

        Path dir = ensureDir();
        String fileName = "airgap-bundle-" + Instant.now().toEpochMilli() + "-"
                + manifestHash.substring(0, Math.min(12, manifestHash.length())) + ".json";
        Path file = dir.resolve(fileName);
        try {
            Files.writeString(file, mapper.writerWithDefaultPrettyPrinter().writeValueAsString(signed),
                    StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("warehouse write failed: " + message(e), e);
        }

        for (AirGapWarehouseEntryEntity prev : entries(tenantId)) {
            if (prev.isActive()) {
                prev.setActive(false);
                entryRepository.save(prev);
            }
        }

        AirGapWarehouseEntryEntity row = new AirGapWarehouseEntryEntity();
        row.setId(UUID.randomUUID());
        row.setTenantId(tenantId);
        row.setPath(file.toAbsolutePath().toString());
        row.setManifestHash(manifestHash);
        row.setSignature(String.valueOf(signed.get("signature")));
        row.setDomainCount(domainCount);
        row.setActive(true);
        row.setDetail("keyId=" + signed.get("keyId") + " bytes=" + fileSize(file));
        row.setCreatedAt(Instant.now());
        entryRepository.save(row);

        auditService.record("AIRGAP_WAREHOUSE_STORE", actor, "AirGapWarehouseEntry",
                row.getId().toString(), "hash=" + manifestHash + " path=" + row.getPath(), tenantId);

        Map<String, Object> out = shell();
        out.put("stored", true);
        out.put("entryId", row.getId().toString());
        out.put("path", row.getPath());
        out.put("manifestHash", manifestHash);
        out.put("domainCount", domainCount);
        out.put("keyId", signed.get("keyId"));
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> items = new ArrayList<>();
        for (AirGapWarehouseEntryEntity e : entries(tenantId)) {
            if (items.size() >= lim) break;
            items.add(toRow(e));
        }
        Map<String, Object> out = shell();
        out.put("warehouseDir", warehouseDir);
        out.put("count", items.size());
        out.put("items", items);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> diff(UUID tenantId) {
        List<AirGapWarehouseEntryEntity> all = entries(tenantId);
        AirGapWarehouseEntryEntity active = activeEntry(all);
        AirGapWarehouseEntryEntity previous = previousEntry(all, active);

        Map<String, Object> out = shell();
        out.put("active", active == null ? null : toRow(active));
        out.put("previous", previous == null ? null : toRow(previous));
        out.put("activeHash", active == null ? null : active.getManifestHash());
        out.put("previousHash", previous == null ? null : previous.getManifestHash());
        out.put("hashChanged", active != null && previous != null
                && !active.getManifestHash().equals(previous.getManifestHash()));
        out.put("domainCountDelta", active == null || previous == null
                ? 0 : active.getDomainCount() - previous.getDomainCount());
        out.put("rollbackAvailable", previous != null);
        return out;
    }

    @Transactional
    public Map<String, Object> rollback(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<AirGapWarehouseEntryEntity> all = entries(tenantId);
        AirGapWarehouseEntryEntity active = activeEntry(all);
        AirGapWarehouseEntryEntity previous = previousEntry(all, active);
        if (previous == null) {
            throw new IllegalArgumentException("no previous warehouse bundle to roll back to");
        }

        Map<String, Object> stored = readBundle(previous.getPath());
        Map<String, Object> result = dryRun
                ? signedBundles.verifySigned(stored, tenantId)
                : signedBundles.importSigned(stored, tenantId, actor);

        if (!dryRun) {
            previous.setActive(true);
            previous.setDetail(truncate("rolled back at " + Instant.now()
                    + (active == null ? "" : " from hash=" + active.getManifestHash()), 2000));
            entryRepository.save(previous);
            if (active != null) {
                active.setActive(false);
                entryRepository.save(active);
            }
            auditService.record("AIRGAP_WAREHOUSE_ROLLBACK", actor, "AirGapWarehouseEntry",
                    previous.getId().toString(),
                    "restored hash=" + previous.getManifestHash()
                            + (active == null ? "" : " replaced=" + active.getManifestHash()), tenantId);
        }

        Map<String, Object> out = shell();
        out.put("dryRun", dryRun);
        out.put("rolledBackTo", previous.getManifestHash());
        out.put("replacedHash", active == null ? null : active.getManifestHash());
        out.put("activeHash", dryRun
                ? (active == null ? null : active.getManifestHash())
                : previous.getManifestHash());
        out.put("path", previous.getPath());
        out.put("verified", result.get("verified"));
        out.put("result", result);
        return out;
    }

    /** Wave 188 — dark-site probe: is the warehouse directory present and writable right now? */
    public Map<String, Object> probeWarehouseDir() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("warehouseDir", warehouseDir);
        try {
            Path dir = ensureDir();
            Path probe = dir.resolve(".airgap-write-probe-" + UUID.randomUUID());
            Files.writeString(probe, "probe", StandardCharsets.UTF_8);
            long size = Files.size(probe);
            Files.deleteIfExists(probe);
            out.put("ok", true);
            out.put("detail", "warehouse dir writable at " + dir.toAbsolutePath() + " (probeBytes=" + size + ")");
        } catch (Exception e) {
            out.put("ok", false);
            out.put("detail", "warehouse dir not writable: " + message(e));
        }
        return out;
    }

    public String warehouseDir() {
        return warehouseDir;
    }

    // ---- helpers ----

    private Path ensureDir() {
        Path dir = Paths.get(warehouseDir);
        try {
            Files.createDirectories(dir);
        } catch (IOException e) {
            throw new IllegalStateException("warehouse dir unavailable: " + message(e), e);
        }
        return dir;
    }

    private Map<String, Object> readBundle(String path) {
        try {
            String json = Files.readString(Paths.get(path), StandardCharsets.UTF_8);
            return mapper.readValue(json, new TypeReference<Map<String, Object>>() { });
        } catch (IOException e) {
            throw new IllegalArgumentException("stored bundle unreadable at " + path + ": " + message(e));
        }
    }

    private List<AirGapWarehouseEntryEntity> entries(UUID tenantId) {
        return tenantId == null
                ? entryRepository.findAllByOrderByCreatedAtDesc()
                : entryRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private static AirGapWarehouseEntryEntity activeEntry(List<AirGapWarehouseEntryEntity> all) {
        for (AirGapWarehouseEntryEntity e : all) {
            if (e.isActive()) return e;
        }
        return all.isEmpty() ? null : all.get(0);
    }

    private static AirGapWarehouseEntryEntity previousEntry(List<AirGapWarehouseEntryEntity> all,
                                                            AirGapWarehouseEntryEntity active) {
        for (AirGapWarehouseEntryEntity e : all) {
            if (active != null && e.getId().equals(active.getId())) continue;
            return e;
        }
        return null;
    }

    private Map<String, Object> toRow(AirGapWarehouseEntryEntity e) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", e.getId().toString());
        row.put("path", e.getPath());
        row.put("manifestHash", e.getManifestHash());
        row.put("domainCount", e.getDomainCount());
        row.put("active", e.isActive());
        row.put("detail", e.getDetail());
        row.put("createdAt", e.getCreatedAt().toString());
        return row;
    }

    private Map<String, Object> shell() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("appliance", "air-gap-warehouse-lite");
        out.put("wave", 189);
        out.put("cue", CUE);
        return out;
    }

    private static long fileSize(Path file) {
        try {
            return Files.size(file);
        } catch (IOException e) {
            return -1L;
        }
    }

    private static int num(Object v) {
        if (v instanceof Number n) return n.intValue();
        try {
            return v == null ? 0 : Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String message(Throwable e) {
        return e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
