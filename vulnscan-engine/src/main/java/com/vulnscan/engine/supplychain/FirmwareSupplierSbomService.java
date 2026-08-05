package com.vulnscan.engine.supplychain;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.FirmwareSbomEntity;
import com.vulnscan.core.entity.FirmwareSbomMergeEntity;
import com.vulnscan.core.entity.FirmwareSbomSyncRunEntity;
import com.vulnscan.core.entity.OpenVexDocumentEntity;
import com.vulnscan.core.entity.SupplierSbomEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.FirmwareSbomMergeRepository;
import com.vulnscan.core.repository.FirmwareSbomRepository;
import com.vulnscan.core.repository.FirmwareSbomSyncRunRepository;
import com.vulnscan.core.repository.OpenVexDocumentRepository;
import com.vulnscan.core.repository.SupplierSbomRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.CraNis2EvidenceService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 130 — Firmware / supplier SBOM merge + CRA evidence lite.
 * Finite State–lite merge over seed JSON — not binary decompiler SaaS / not full FDA 524B product.
 */
@Service
public class FirmwareSupplierSbomService {

    public static final String CUE =
            "Firmware/supplier SBOM merge lite — not Finite State / Binarly binary analysis SaaS / not full FDA 524B product";

    private final FirmwareSbomRepository firmwareRepository;
    private final SupplierSbomRepository supplierRepository;
    private final FirmwareSbomMergeRepository mergeRepository;
    private final FirmwareSbomSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final OpenVexDocumentRepository openVexDocumentRepository;
    private final CraProductRepository craProductRepository;
    private final CraNis2EvidenceService craEvidenceService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public FirmwareSupplierSbomService(FirmwareSbomRepository firmwareRepository,
                                       SupplierSbomRepository supplierRepository,
                                       FirmwareSbomMergeRepository mergeRepository,
                                       FirmwareSbomSyncRunRepository syncRunRepository,
                                       ApplicationRepository applicationRepository,
                                       OpenVexDocumentRepository openVexDocumentRepository,
                                       @Autowired(required = false) CraProductRepository craProductRepository,
                                       @Autowired(required = false) CraNis2EvidenceService craEvidenceService,
                                       AuditService auditService) {
        this.firmwareRepository = firmwareRepository;
        this.supplierRepository = supplierRepository;
        this.mergeRepository = mergeRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.openVexDocumentRepository = openVexDocumentRepository;
        this.craProductRepository = craProductRepository;
        this.craEvidenceService = craEvidenceService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listDevices(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (FirmwareSbomEntity e : devicesFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getRemoteId()) + " "
                        + nullToEmpty(e.getDeviceModel()) + " " + nullToEmpty(e.getVersion()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(deviceView(e));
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
        List<FirmwareSbomEntity> devices = devicesFor(tenantId);
        List<SupplierSbomEntity> suppliers = suppliersFor(tenantId);
        List<FirmwareSbomMergeEntity> merges = mergesFor(tenantId);
        int bound = 0;
        int craLinked = 0;
        int components = 0;
        Instant lastSync = null;
        for (FirmwareSbomEntity e : devices) {
            if (e.getApplicationId() != null) bound++;
            if (e.getCraProductId() != null) craLinked++;
            components += e.getComponentCount();
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        int mergedOk = 0;
        int conflicts = 0;
        for (FirmwareSbomMergeEntity m : merges) {
            if ("MERGED".equals(m.getMergeStatus())) mergedOk++;
            conflicts += m.getConflictCount();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("devices", devices.size());
        out.put("suppliers", suppliers.size());
        out.put("bound", bound);
        out.put("craLinked", craLinked);
        out.put("totalComponents", components);
        out.put("merges", merges.size());
        out.put("mergesOk", mergedOk);
        out.put("conflicts", conflicts);
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncDevices(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        List<Map<String, Object>> candidates = seedDevices(limit);
        String mode = forceSeed ? "devices-forceSeed" : "devices-seed";

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(deviceView(upsertDevice(tenantId, c, "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("FIRMWARE_SBOM_SYNC", actor, "FirmwareSbom", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Firmware SBOM sync dry-run — set dryRun:false; forceSeed for lab"
                : "Firmware SBOMs seeded (lab catalog; " + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> bindDevice(UUID deviceId, Map<String, Object> body, UUID tenantId, String actor) {
        FirmwareSbomEntity e = firmwareRepository.findById(deviceId)
                .orElseThrow(() -> new IllegalArgumentException("Firmware SBOM not found"));
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        UUID applicationId;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            applicationId = findOrCreateApp("fw-" + e.getRemoteId(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);

        UUID craProductId = resolveCraProductId(body, e);
        if (craProductId != null) {
            e.setCraProductId(craProductId);
        }

        e.setUpdatedAt(Instant.now());
        firmwareRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("FIRMWARE_SBOM_BOUND", actor, "FirmwareSbom",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = deviceView(e);
        out.put("bound", true);
        out.put("cue", "Firmware SBOM bound to local application"
                + (craProductId != null ? " (CRA product linked)" : ""));
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listSuppliers(UUID tenantId, String q, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SupplierSbomEntity e : suppliersFor(tenantId)) {
            if (needle != null) {
                String hay = (e.getSupplierName() + " " + e.getProductName() + " "
                        + nullToEmpty(e.getRemoteId()) + " " + nullToEmpty(e.getVersion()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(supplierView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncSuppliers(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        List<Map<String, Object>> candidates = seedSuppliers(limit);
        String mode = forceSeed ? "suppliers-forceSeed" : "suppliers-seed";

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(supplierView(upsertSupplier(tenantId, c, "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("SUPPLIER_SBOM_SYNC", actor, "SupplierSbom", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Supplier SBOM sync dry-run — set dryRun:false; forceSeed for lab"
                : "Supplier SBOMs seeded (lab catalog; " + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> merge(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("firmwareSbomId") == null) {
            throw new IllegalArgumentException("firmwareSbomId required");
        }
        boolean dryRun = body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID firmwareId = UUID.fromString(String.valueOf(body.get("firmwareSbomId")));
        FirmwareSbomEntity firmware = firmwareRepository.findById(firmwareId)
                .orElseThrow(() -> new IllegalArgumentException("Firmware SBOM not found"));

        SupplierSbomEntity supplier = null;
        if (body.get("supplierSbomId") != null && !String.valueOf(body.get("supplierSbomId")).isBlank()) {
            UUID supplierId = UUID.fromString(String.valueOf(body.get("supplierSbomId")));
            supplier = supplierRepository.findById(supplierId)
                    .orElseThrow(() -> new IllegalArgumentException("Supplier SBOM not found"));
        } else {
            supplier = bestMatchingSupplier(firmware, suppliersFor(tenantId));
            if (supplier == null) {
                throw new IllegalArgumentException("No supplier SBOM available for merge");
            }
        }

        Map<String, Object> mergeResult = computeMerge(firmware, supplier);
        Map<String, Object> out = new LinkedHashMap<>(mergeResult);
        out.put("dryRun", dryRun);
        out.put("firmwareSbomId", firmware.getId().toString());
        out.put("supplierSbomId", supplier.getId().toString());
        out.put("firmwareName", firmware.getName());
        out.put("supplierName", supplier.getSupplierName() + " / " + supplier.getProductName());

        if (!dryRun) {
            FirmwareSbomMergeEntity row = persistMerge(tenantId, firmware, supplier, mergeResult);
            out.put("mergeId", row.getId().toString());
            out.put("mergeStatus", row.getMergeStatus());
            recordRun(tenantId, "merge", false, 0, 1, 0,
                    "overlap=" + row.getOverlapCount() + " conflicts=" + row.getConflictCount(), actor);
            auditService.record("FIRMWARE_SBOM_MERGE", actor, "FirmwareSbomMerge",
                    row.getId().toString(), firmware.getName(), tenantId);
        } else {
            out.put("cue", "Merge dry-run — set dryRun:false to persist");
        }
        if (!out.containsKey("cue")) {
            out.put("cue", "Firmware+supplier SBOM merged (" + CUE + ")");
        }
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean bindApps = body == null || body.get("bindApps") == null
                || Boolean.parseBoolean(String.valueOf(body.get("bindApps")));

        Map<String, Object> syncDevices = syncDevices(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);
        Map<String, Object> syncSuppliers = syncSuppliers(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);

        List<Map<String, Object>> results = new ArrayList<>();
        int merged = 0;
        int bound = 0;

        for (FirmwareSbomEntity device : devicesFor(tenantId)) {
            SupplierSbomEntity supplier = bestMatchingSupplier(device, suppliersFor(tenantId));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("deviceId", device.getId().toString());
            row.put("deviceName", device.getName());
            if (supplier == null) {
                row.put("skipped", true);
                row.put("reason", "no matching supplier");
                results.add(row);
                continue;
            }
            row.put("supplierId", supplier.getId().toString());
            row.put("supplierName", supplier.getProductName());

            if (dryRun) {
                Map<String, Object> preview = computeMerge(device, supplier);
                row.put("wouldMerge", true);
                row.put("overlapCount", preview.get("overlapCount"));
                row.put("conflictCount", preview.get("conflictCount"));
                results.add(row);
                continue;
            }

            Map<String, Object> mergeResult = computeMerge(device, supplier);
            FirmwareSbomMergeEntity mergeRow = persistMerge(tenantId, device, supplier, mergeResult);
            merged++;
            row.put("mergeId", mergeRow.getId().toString());
            row.put("mergeStatus", mergeRow.getMergeStatus());
            row.put("overlapCount", mergeRow.getOverlapCount());
            row.put("conflictCount", mergeRow.getConflictCount());

            if (bindApps && device.getApplicationId() == null) {
                bindDevice(device.getId(), Map.of("autoCreate", true), tenantId, actor);
                bound++;
                row.put("bound", true);
            }
            results.add(row);
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, (Integer) syncDevices.get("upserted") + (Integer) syncSuppliers.get("upserted"),
                merged, bound, null, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("devicesUpserted", syncDevices.get("upserted"));
        out.put("suppliersUpserted", syncSuppliers.get("upserted"));
        out.put("merged", merged);
        out.put("bound", bound);
        out.put("results", results);
        out.put("cue", dryRun
                ? "Would seed devices+suppliers, merge each with best-matching supplier, bind apps"
                : "Firmware/supplier pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listMerges(UUID tenantId, UUID firmwareSbomId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        List<FirmwareSbomMergeEntity> source = firmwareSbomId == null
                ? mergesFor(tenantId)
                : mergeRepository.findByFirmwareSbomIdOrderByCreatedAtDesc(firmwareSbomId);
        for (FirmwareSbomMergeEntity m : source) {
            items.add(mergeView(m));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getMerge(UUID mergeId, UUID tenantId) {
        FirmwareSbomMergeEntity m = mergeRepository.findById(mergeId)
                .orElseThrow(() -> new IllegalArgumentException("Merge not found"));
        Map<String, Object> out = mergeView(m);
        if (m.getResultJson() != null && !m.getResultJson().isBlank()) {
            try {
                out.put("result", mapper.readValue(m.getResultJson(), Map.class));
            } catch (Exception ex) {
                out.put("resultRaw", m.getResultJson());
            }
        }
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> cacheLookup(UUID tenantId, String deviceModel, String name) {
        String model = deviceModel == null || deviceModel.isBlank() ? null : deviceModel.trim();
        String nm = name == null || name.isBlank() ? null : name.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> hits = new ArrayList<>();
        for (FirmwareSbomEntity e : devicesFor(tenantId)) {
            boolean match = false;
            if (model != null && e.getDeviceModel() != null
                    && e.getDeviceModel().toLowerCase(Locale.ROOT).contains(model.toLowerCase(Locale.ROOT))) {
                match = true;
            }
            if (nm != null && (e.getName().toLowerCase(Locale.ROOT).contains(nm)
                    || e.getRemoteId().toLowerCase(Locale.ROOT).contains(nm))) {
                match = true;
            }
            if (match) {
                Map<String, Object> row = deviceView(e);
                mergeRepository.findByFirmwareSbomIdOrderByCreatedAtDesc(e.getId()).stream().findFirst()
                        .ifPresent(m -> {
                            row.put("lastMergeId", m.getId().toString());
                            row.put("lastMergeStatus", m.getMergeStatus());
                            row.put("overlapCount", m.getOverlapCount());
                            row.put("conflictCount", m.getConflictCount());
                        });
                hits.add(row);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("found", !hits.isEmpty());
        out.put("count", hits.size());
        out.put("items", hits);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evidence(UUID tenantId) {
        List<FirmwareSbomEntity> devices = devicesFor(tenantId);
        List<FirmwareSbomMergeEntity> merges = mergesFor(tenantId);
        List<Map<String, Object>> deviceRows = new ArrayList<>();
        int withSbom = 0;
        int bound = 0;
        int craLinked = 0;
        for (FirmwareSbomEntity d : devices) {
            if (d.getRawJson() != null && !d.getRawJson().isBlank()) withSbom++;
            if (d.getApplicationId() != null) bound++;
            if (d.getCraProductId() != null) craLinked++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", d.getId().toString());
            row.put("name", d.getName());
            row.put("deviceModel", d.getDeviceModel());
            row.put("format", d.getFormat());
            row.put("componentCount", d.getComponentCount());
            row.put("sbomPresent", d.getRawJson() != null && !d.getRawJson().isBlank());
            row.put("applicationId", d.getApplicationId() == null ? null : d.getApplicationId().toString());
            row.put("craProductId", d.getCraProductId() == null ? null : d.getCraProductId().toString());
            deviceRows.add(row);
        }

        List<Map<String, Object>> mergeRows = new ArrayList<>();
        int totalConflicts = 0;
        for (FirmwareSbomMergeEntity m : merges.subList(0, Math.min(20, merges.size()))) {
            mergeRows.add(mergeView(m));
            totalConflicts += m.getConflictCount();
        }

        List<OpenVexDocumentEntity> vexDocs = openVexFor(tenantId);
        Map<String, Object> vexCue = new LinkedHashMap<>();
        vexCue.put("documentCount", vexDocs.size());
        vexCue.put("available", !vexDocs.isEmpty());
        vexCue.put("note", vexDocs.isEmpty()
                ? "No OpenVEX documents — sync Wave 106 OpenVEX catalog for VEX exception cues"
                : "OpenVEX documents available for firmware component exception exchange");

        Map<String, Object> craCue = new LinkedHashMap<>();
        craCue.put("available", craProductRepository != null);
        if (craEvidenceService != null) {
            try {
                Map<String, Object> readiness = craEvidenceService.readiness(tenantId);
                craCue.put("readinessScorePercent", readiness.get("scorePercent"));
                craCue.put("productsBound", readiness.get("productsBound"));
                craCue.put("wave127Link", "CRA/NIS2 evidence pack lite (Wave 127) — bind firmware SBOMs to CRA products");
            } catch (Exception ex) {
                craCue.put("readinessError", ex.getMessage());
            }
        } else {
            craCue.put("wave127Link", "CRA tables not loaded — optional Wave 127 linkage");
        }
        craCue.put("firmwareCraLinked", craLinked);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("wave", 130);
        out.put("devices", deviceRows);
        out.put("deviceCount", devices.size());
        out.put("sbomPresent", withSbom);
        out.put("bound", bound);
        out.put("merges", mergeRows);
        out.put("mergeCount", merges.size());
        out.put("totalConflicts", totalConflicts);
        out.put("vex", vexCue);
        out.put("cra", craCue);
        out.put("scanType", "FIRMWARE");
        out.put("cue", "CRA-oriented firmware SBOM evidence — " + CUE);
        return out;
    }

    private FirmwareSbomMergeEntity persistMerge(UUID tenantId, FirmwareSbomEntity firmware,
                                                  SupplierSbomEntity supplier,
                                                  Map<String, Object> mergeResult) {
        Instant now = Instant.now();
        FirmwareSbomMergeEntity row = new FirmwareSbomMergeEntity();
        row.setId(UUID.randomUUID());
        row.setTenantId(tenantId);
        row.setFirmwareSbomId(firmware.getId());
        row.setSupplierSbomId(supplier.getId());
        row.setOverlapCount((Integer) mergeResult.get("overlapCount"));
        row.setAddedCount((Integer) mergeResult.get("addedCount"));
        row.setConflictCount((Integer) mergeResult.get("conflictCount"));
        row.setMergeStatus((Integer) mergeResult.get("conflictCount") > 0 ? "MERGED_WITH_CONFLICTS" : "MERGED");
        try {
            row.setResultJson(mapper.writeValueAsString(mergeResult.get("merged")));
        } catch (Exception ex) {
            row.setResultJson("{}");
        }
        row.setCreatedAt(now);
        mergeRepository.save(row);

        firmware.setSource("MERGE");
        firmware.setComponentCount((Integer) mergeResult.get("unionCount"));
        firmware.setSyncedAt(now);
        firmware.setUpdatedAt(now);
        try {
            firmware.setRawJson(mapper.writeValueAsString(mergeResult.get("merged")));
        } catch (Exception ignored) {
            // keep prior rawJson
        }
        firmwareRepository.save(firmware);
        return row;
    }

    private Map<String, Object> computeMerge(FirmwareSbomEntity firmware, SupplierSbomEntity supplier) {
        Map<String, String> fwComponents = parseComponents(firmware.getRawJson());
        Map<String, String> supComponents = parseComponents(supplier.getRawJson());

        int overlap = 0;
        int added = 0;
        int conflicts = 0;
        Map<String, Map<String, String>> union = new LinkedHashMap<>();

        for (Map.Entry<String, String> e : fwComponents.entrySet()) {
            Map<String, String> entry = new LinkedHashMap<>();
            entry.put("name", e.getKey());
            entry.put("version", e.getValue());
            entry.put("source", "firmware");
            union.put(e.getKey().toLowerCase(Locale.ROOT), entry);
        }

        for (Map.Entry<String, String> e : supComponents.entrySet()) {
            String key = e.getKey().toLowerCase(Locale.ROOT);
            if (union.containsKey(key)) {
                overlap++;
                Map<String, String> existing = union.get(key);
                String fwVer = nullToEmpty(existing.get("version"));
                String supVer = nullToEmpty(e.getValue());
                if (!fwVer.isBlank() && !supVer.isBlank() && !fwVer.equals(supVer)) {
                    conflicts++;
                    existing.put("conflict", "true");
                    existing.put("supplierVersion", supVer);
                }
                existing.put("source", "both");
            } else {
                added++;
                Map<String, String> entry = new LinkedHashMap<>();
                entry.put("name", e.getKey());
                entry.put("version", e.getValue());
                entry.put("source", "supplier");
                union.put(key, entry);
            }
        }

        List<Map<String, String>> components = new ArrayList<>(union.values());
        Map<String, Object> merged = new LinkedHashMap<>();
        merged.put("components", components);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("overlapCount", overlap);
        out.put("addedCount", added);
        out.put("conflictCount", conflicts);
        out.put("unionCount", components.size());
        out.put("merged", merged);
        return out;
    }

    private SupplierSbomEntity bestMatchingSupplier(FirmwareSbomEntity device, List<SupplierSbomEntity> suppliers) {
        if (suppliers.isEmpty()) return null;
        Map<String, String> fw = parseComponents(device.getRawJson());
        Set<String> fwNames = new LinkedHashSet<>();
        for (String k : fw.keySet()) fwNames.add(k.toLowerCase(Locale.ROOT));

        SupplierSbomEntity best = null;
        int bestScore = -1;
        for (SupplierSbomEntity s : suppliers) {
            int score = 0;
            Map<String, String> sup = parseComponents(s.getRawJson());
            for (String k : sup.keySet()) {
                if (fwNames.contains(k.toLowerCase(Locale.ROOT))) score++;
            }
            String remote = device.getRemoteId() == null ? "" : device.getRemoteId().toLowerCase(Locale.ROOT);
            String supRemote = s.getRemoteId() == null ? "" : s.getRemoteId().toLowerCase(Locale.ROOT);
            if (remote.contains("router") && supRemote.contains("openssl")) score += 2;
            if (remote.contains("plc") && supRemote.contains("freertos")) score += 2;
            if (remote.contains("medical") && supRemote.contains("mbedtls")) score += 2;
            if (remote.contains("gateway") && supRemote.contains("openssl")) score += 1;
            if (score > bestScore) {
                bestScore = score;
                best = s;
            }
        }
        return best == null ? suppliers.get(0) : best;
    }

    private Map<String, String> parseComponents(String rawJson) {
        Map<String, String> out = new LinkedHashMap<>();
        if (rawJson == null || rawJson.isBlank()) return out;
        try {
            JsonNode root = mapper.readTree(rawJson);
            JsonNode arr = root.get("components");
            if (arr == null || !arr.isArray()) return out;
            for (JsonNode n : arr) {
                String name = n.path("name").asText(null);
                if (name == null || name.isBlank()) continue;
                out.put(name, n.path("version").asText(""));
            }
        } catch (Exception ignored) {
            // empty
        }
        return out;
    }

    private UUID resolveCraProductId(Map<String, Object> body, FirmwareSbomEntity device) {
        if (body != null && body.get("craProductId") != null
                && !String.valueOf(body.get("craProductId")).isBlank()) {
            try {
                UUID id = UUID.fromString(String.valueOf(body.get("craProductId")));
                if (craProductRepository != null && craProductRepository.findById(id).isPresent()) {
                    return id;
                }
            } catch (IllegalArgumentException ignored) {
                // optional — don't hard-fail
            }
            return null;
        }
        if (craProductRepository == null) return null;
        String remote = mapDeviceToCraRemote(device.getRemoteId());
        if (remote != null) {
            return craProductRepository.findByRemoteId(remote).map(CraProductEntity::getId).orElse(null);
        }
        return null;
    }

    private String mapDeviceToCraRemote(String deviceRemoteId) {
        if (deviceRemoteId == null) return null;
        return switch (deviceRemoteId) {
            case "router-fw" -> "edge-gateway-fw";
            case "medical-gateway" -> "edge-gateway-fw";
            case "plc-controller" -> "iot-sensor-hub";
            default -> null;
        };
    }

    private FirmwareSbomEntity upsertDevice(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        FirmwareSbomEntity e = (tenantId == null
                ? firmwareRepository.findByRemoteId(remoteId)
                : firmwareRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(FirmwareSbomEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setRemoteId(remoteId);
        e.setName(String.valueOf(c.get("name")));
        e.setDeviceModel(String.valueOf(c.get("deviceModel")));
        e.setVersion(String.valueOf(c.get("version")));
        e.setFormat(String.valueOf(c.get("format")));
        e.setSource(source);
        try {
            String json = mapper.writeValueAsString(c.get("raw"));
            e.setRawJson(json.length() > 8192 ? json.substring(0, 8192) : json);
            e.setComponentCount(((List<?>) ((Map<?, ?>) c.get("raw")).get("components")).size());
        } catch (Exception ex) {
            e.setComponentCount(0);
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return firmwareRepository.save(e);
    }

    private SupplierSbomEntity upsertSupplier(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        SupplierSbomEntity e = (tenantId == null
                ? supplierRepository.findByRemoteId(remoteId)
                : supplierRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(SupplierSbomEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setRemoteId(remoteId);
        e.setSupplierName(String.valueOf(c.get("supplierName")));
        e.setProductName(String.valueOf(c.get("productName")));
        e.setVersion(String.valueOf(c.get("version")));
        e.setFormat(String.valueOf(c.get("format")));
        e.setSource(source);
        try {
            String json = mapper.writeValueAsString(c.get("raw"));
            e.setRawJson(json.length() > 8192 ? json.substring(0, 8192) : json);
            e.setComponentCount(((List<?>) ((Map<?, ?>) c.get("raw")).get("components")).size());
        } catch (Exception ex) {
            e.setComponentCount(0);
        }
        e.setUpdatedAt(Instant.now());
        return supplierRepository.save(e);
    }

    private List<Map<String, Object>> seedDevices(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedDevice("router-fw", "Router Firmware SBOM", "ACME-RTR-2000", "4.2.0", "CYCLONEDX",
                components("openssl", "3.0.12", "busybox", "1.36.1", "linux-kernel", "5.15.148",
                        "dropbear", "2022.83", "zlib", "1.2.13")));
        out.add(seedDevice("plc-controller", "PLC Controller SBOM", "SIEMENS-S7-1200", "2.1.3", "SPDX",
                components("freertos", "10.5.1", "lwip", "2.1.3", "modbus-stack", "1.6.0",
                        "mbedtls", "3.4.0", "cjson", "1.7.16")));
        out.add(seedDevice("medical-gateway", "Medical Gateway SBOM", "MED-GW-500", "1.8.0", "CYCLONEDX",
                components("mbedtls", "3.5.1", "openssl", "3.0.12", "hl7-lib", "2.4.0",
                        "sqlite", "3.44.0", "curl", "8.4.0", "openssh", "9.5p1")));
        out.add(seedDevice("iot-hvac", "IoT HVAC Controller SBOM", "HVAC-CTRL-100", "3.0.1", "SPDX",
                components("openssl", "1.1.1w", "mqtt-client", "1.3.2", "coap", "4.3.3")));
        return out.subList(0, Math.min(limit, out.size()));
    }

    private List<Map<String, Object>> seedSuppliers(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedSupplier("openssl-lib", "OpenSSL Foundation", "OpenSSL Library Stack", "3.0.12", "CYCLONEDX",
                components("openssl", "3.0.12", "libcrypto", "3.0.12", "libssl", "3.0.12")));
        out.add(seedSupplier("freertos-bsp", "Amazon/FreeRTOS", "FreeRTOS BSP Bundle", "10.5.1", "SPDX",
                components("freertos", "10.5.1", "lwip", "2.1.3", "tcpip", "1.0.0", "modbus-stack", "1.6.0")));
        out.add(seedSupplier("mbedtls-stack", "ARM Mbed", "mbedTLS Crypto Stack", "3.5.1", "CYCLONEDX",
                components("mbedtls", "3.5.1", "psa-crypto", "1.1.0", "x509", "3.5.1")));
        out.add(seedSupplier("zlib-lib", "zlib Project", "zlib Compression Library", "1.2.13", "SPDX",
                components("zlib", "1.2.13")));
        return out.subList(0, Math.min(limit, out.size()));
    }

    private Map<String, Object> seedDevice(String remoteId, String name, String model, String version,
                                           String format, Map<String, Object> raw) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("name", name);
        m.put("deviceModel", model);
        m.put("version", version);
        m.put("format", format);
        m.put("raw", raw);
        return m;
    }

    private Map<String, Object> seedSupplier(String remoteId, String supplierName, String productName,
                                             String version, String format, Map<String, Object> raw) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", remoteId);
        m.put("supplierName", supplierName);
        m.put("productName", productName);
        m.put("version", version);
        m.put("format", format);
        m.put("raw", raw);
        return m;
    }

    private Map<String, Object> components(String... nameVersionPairs) {
        List<Map<String, String>> list = new ArrayList<>();
        for (int i = 0; i + 1 < nameVersionPairs.length; i += 2) {
            Map<String, String> c = new LinkedHashMap<>();
            c.put("name", nameVersionPairs[i]);
            c.put("version", nameVersionPairs[i + 1]);
            list.add(c);
        }
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("components", list);
        return raw;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "firmware-device" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setVersion("latest");
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        app.setOwners("firmware-sbom");
        app.setTags("FIRMWARE,SBOM");
        return applicationRepository.save(app);
    }

    private List<FirmwareSbomEntity> devicesFor(UUID tenantId) {
        if (tenantId == null) return firmwareRepository.findAllByOrderByNameAsc();
        List<FirmwareSbomEntity> t = firmwareRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return firmwareRepository.findAllByOrderByNameAsc();
    }

    private List<SupplierSbomEntity> suppliersFor(UUID tenantId) {
        if (tenantId == null) return supplierRepository.findAllByOrderByProductNameAsc();
        List<SupplierSbomEntity> t = supplierRepository.findByTenantIdOrderByProductNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return supplierRepository.findAllByOrderByProductNameAsc();
    }

    private List<FirmwareSbomMergeEntity> mergesFor(UUID tenantId) {
        if (tenantId == null) return mergeRepository.findAllByOrderByCreatedAtDesc();
        List<FirmwareSbomMergeEntity> t = mergeRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return mergeRepository.findAllByOrderByCreatedAtDesc();
    }

    private List<OpenVexDocumentEntity> openVexFor(UUID tenantId) {
        if (tenantId == null) return openVexDocumentRepository.findAllByOrderByNameAsc();
        List<OpenVexDocumentEntity> t = openVexDocumentRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return openVexDocumentRepository.findAllByOrderByNameAsc();
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int merged, int bound, String detail, String actor) {
        FirmwareSbomSyncRunEntity run = new FirmwareSbomSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setUpserted(upserted);
        run.setMerged(merged);
        run.setBound(bound);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<FirmwareSbomSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < runs.size() && i < limit; i++) {
            FirmwareSbomSyncRunEntity r = runs.get(i);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", r.getId().toString());
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("upserted", r.getUpserted());
            row.put("merged", r.getMerged());
            row.put("bound", r.getBound());
            row.put("createdAt", r.getCreatedAt().toString());
            out.add(row);
        }
        return out;
    }

    private Map<String, Object> deviceView(FirmwareSbomEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("deviceModel", e.getDeviceModel());
        m.put("version", e.getVersion());
        m.put("format", e.getFormat());
        m.put("componentCount", e.getComponentCount());
        m.put("source", e.getSource());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("craProductId", e.getCraProductId() == null ? null : e.getCraProductId().toString());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> supplierView(SupplierSbomEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("supplierName", e.getSupplierName());
        m.put("productName", e.getProductName());
        m.put("version", e.getVersion());
        m.put("format", e.getFormat());
        m.put("componentCount", e.getComponentCount());
        m.put("source", e.getSource());
        return m;
    }

    private Map<String, Object> mergeView(FirmwareSbomMergeEntity m) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", m.getId().toString());
        out.put("firmwareSbomId", m.getFirmwareSbomId().toString());
        out.put("supplierSbomId", m.getSupplierSbomId() == null ? null : m.getSupplierSbomId().toString());
        out.put("mergeStatus", m.getMergeStatus());
        out.put("overlapCount", m.getOverlapCount());
        out.put("addedCount", m.getAddedCount());
        out.put("conflictCount", m.getConflictCount());
        out.put("createdAt", m.getCreatedAt().toString());
        return out;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
