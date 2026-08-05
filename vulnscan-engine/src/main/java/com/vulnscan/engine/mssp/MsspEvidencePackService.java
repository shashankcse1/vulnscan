package com.vulnscan.engine.mssp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.MsspCustomerEntity;
import com.vulnscan.core.entity.MsspEvidencePackEntity;
import com.vulnscan.core.entity.MsspSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.MsspCustomerRepository;
import com.vulnscan.core.repository.MsspEvidencePackRepository;
import com.vulnscan.core.repository.MsspSyncRunRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.cnapp.BlindSpotCoverageService;
import com.vulnscan.engine.cnapp.LeadershipScorecardService;
import com.vulnscan.engine.compliance.CraNis2EvidenceService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 132 — MSSP multi-tenant evidence pack export lite.
 * Per-customer evidence bundles for managed security providers — not full MSSP portal SaaS
 * / not encrypted per-tenant SaaS isolation product.
 */
@Service
public class MsspEvidencePackService {

    public static final String CUE =
            "MSSP evidence pack export lite — not full MSSP portal SaaS / not encrypted per-tenant SaaS isolation";

    private static final UUID TENANT_ACME = UUID.fromString("a1000001-0000-4000-8000-000000000001");
    private static final UUID TENANT_HOSPITAL = UUID.fromString("a1000002-0000-4000-8000-000000000002");
    private static final UUID TENANT_LOGISTICS = UUID.fromString("a1000003-0000-4000-8000-000000000003");

    private final MsspCustomerRepository customerRepository;
    private final MsspEvidencePackRepository packRepository;
    private final MsspSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;
    private final AuditService auditService;
    private final CraNis2EvidenceService craEvidenceService;
    private final BlindSpotCoverageService blindSpotCoverageService;
    private final LeadershipScorecardService leadershipScorecardService;
    private final ObjectMapper mapper = new ObjectMapper();

    public MsspEvidencePackService(MsspCustomerRepository customerRepository,
                                   MsspEvidencePackRepository packRepository,
                                   MsspSyncRunRepository syncRunRepository,
                                   ApplicationRepository applicationRepository,
                                   FindingRepository findingRepository,
                                   ScanJobRepository scanJobRepository,
                                   AuditService auditService,
                                   @Autowired(required = false) CraNis2EvidenceService craEvidenceService,
                                   @Autowired(required = false) BlindSpotCoverageService blindSpotCoverageService,
                                   @Autowired(required = false) LeadershipScorecardService leadershipScorecardService) {
        this.customerRepository = customerRepository;
        this.packRepository = packRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
        this.auditService = auditService;
        this.craEvidenceService = craEvidenceService;
        this.blindSpotCoverageService = blindSpotCoverageService;
        this.leadershipScorecardService = leadershipScorecardService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listCustomers(UUID tenantId, String q, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (MsspCustomerEntity c : customersFor(tenantId)) {
            if (st != null && !st.equals(c.getStatus())) continue;
            if (needle != null) {
                String hay = (c.getName() + " " + c.getRemoteId() + " "
                        + nullToEmpty(c.getTier()) + " " + nullToEmpty(c.getContactEmail()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(customerView(c));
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
        List<MsspCustomerEntity> customers = customersFor(tenantId);
        int active = 0, bound = 0, premium = 0;
        for (MsspCustomerEntity c : customers) {
            if ("ACTIVE".equals(c.getStatus())) active++;
            if (c.getApplicationId() != null) bound++;
            if ("PREMIUM".equals(c.getTier())) premium++;
        }
        List<MsspEvidencePackEntity> packs = packsForCustomers(customers);
        int ready = 0, overdue = 0;
        Instant now = Instant.now();
        for (MsspEvidencePackEntity p : packs) {
            if ("READY".equals(p.getStatus())) ready++;
            if (p.getExpiresAt() != null && p.getExpiresAt().isBefore(now)) overdue++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("customers", customers.size());
        out.put("active", active);
        out.put("bound", bound);
        out.put("premium", premium);
        out.put("packs", packs.size());
        out.put("packsReady", ready);
        out.put("packsOverdue", overdue);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 132);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> syncCustomers(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> candidates = seedCustomers();
        String mode = forceSeed ? "customers-forceSeed" : "customers-seed";

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(customerView(upsertCustomer(tenantId, c, "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("MSSP_CUSTOMER_SYNC", actor, "MsspCustomer", null,
                "upserted=" + (dryRun ? 0 : upserted.size()), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "MSSP customer sync dry-run — set dryRun:false; forceSeed for lab"
                : "MSSP customers seeded (lab catalog; " + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> bindCustomer(UUID customerId, Map<String, Object> body, UUID tenantId, String actor) {
        MsspCustomerEntity c = customerRepository.findById(customerId)
                .orElseThrow(() -> new IllegalArgumentException("MSSP customer not found"));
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
            applicationId = findOrCreateApp("mssp-" + c.getRemoteId(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        c.setApplicationId(applicationId);
        c.setUpdatedAt(Instant.now());
        customerRepository.save(c);
        recordRun(tenantId, "bind", false, 0, 0, 1, c.getRemoteId(), actor);
        auditService.record("MSSP_CUSTOMER_BOUND", actor, "MsspCustomer",
                c.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = customerView(c);
        out.put("bound", true);
        out.put("cue", "MSSP customer bound to local application");
        return out;
    }

    @Transactional
    public Map<String, Object> generatePack(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String packType = body == null || body.get("packType") == null
                ? "FULL" : String.valueOf(body.get("packType")).toUpperCase(Locale.ROOT);

        UUID customerId = null;
        if (body != null && body.get("customerId") != null
                && !String.valueOf(body.get("customerId")).isBlank()) {
            customerId = UUID.fromString(String.valueOf(body.get("customerId")));
        }

        List<MsspCustomerEntity> targets = new ArrayList<>();
        if (customerId != null) {
            MsspCustomerEntity c = customerRepository.findById(customerId)
                    .orElseThrow(() -> new IllegalArgumentException("MSSP customer not found"));
            targets.add(c);
        } else {
            targets.addAll(customersFor(tenantId));
            if (targets.isEmpty()) {
                throw new IllegalArgumentException("No MSSP customers — sync first");
            }
        }

        List<Map<String, Object>> generated = new ArrayList<>();
        Instant now = Instant.now();
        for (MsspCustomerEntity customer : targets) {
            Map<String, Object> packJson = buildPackJson(customer, packType, now);
            if (dryRun) {
                Map<String, Object> preview = new LinkedHashMap<>();
                preview.put("customerId", customer.getId().toString());
                preview.put("customerName", customer.getName());
                preview.put("packType", packType);
                preview.put("artifactCount", packJson.get("artifactCount"));
                preview.put("dryRun", true);
                generated.add(preview);
            } else {
                MsspEvidencePackEntity row = persistPack(customer, packType, packJson, now);
                generated.add(packView(row));
            }
        }

        if (!dryRun) {
            recordRun(tenantId, "generate-" + packType, false, 0, generated.size(), 0,
                    "packs=" + generated.size(), actor);
            auditService.record("MSSP_PACK_GENERATE", actor, "MsspEvidencePack", packType,
                    "generated=" + generated.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("packType", packType);
        out.put("generated", generated.size());
        out.put("items", generated);
        out.put("cue", dryRun
                ? "MSSP pack generate dry-run — set dryRun:false to persist"
                : "MSSP evidence packs generated (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, UUID customerId, String packType, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String pt = packType == null || packType.isBlank() ? null : packType.trim().toUpperCase(Locale.ROOT);
        List<MsspCustomerEntity> customers = customersFor(tenantId);
        java.util.Set<UUID> customerIds = new java.util.LinkedHashSet<>();
        for (MsspCustomerEntity c : customers) customerIds.add(c.getId());
        if (customerId != null) customerIds.retainAll(java.util.Set.of(customerId));

        List<Map<String, Object>> items = new ArrayList<>();
        for (MsspEvidencePackEntity p : packRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc()) {
            if (!customerIds.isEmpty() && !customerIds.contains(p.getCustomerId())) continue;
            if (pt != null && !pt.equals(p.getPackType())) continue;
            items.add(packView(p));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportPack(UUID packId, UUID tenantId) {
        MsspEvidencePackEntity p = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("MSSP evidence pack not found"));
        MsspCustomerEntity customer = customerRepository.findById(p.getCustomerId()).orElse(null);
        if (customer != null && tenantId != null) {
            List<MsspCustomerEntity> scoped = customersFor(tenantId);
            boolean allowed = scoped.stream().anyMatch(c -> c.getId().equals(customer.getId()));
            if (!allowed && !scoped.isEmpty()) {
                throw new IllegalArgumentException("MSSP evidence pack not found");
            }
        }
        Map<String, Object> out = packView(p);
        out.put("status", p.getStatus());
        out.put("export", parseJson(p.getExportJson()));
        out.put("summary", parseJson(p.getSummaryJson()));
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> deliverPack(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        MsspEvidencePackEntity p = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("MSSP evidence pack not found"));
        MsspCustomerEntity customer = customerRepository.findById(p.getCustomerId()).orElse(null);

        String channel = body != null && body.get("channel") != null
                ? String.valueOf(body.get("channel")) : "manual-export";
        Instant deliveredAt = Instant.now();
        String detail = "channel=" + channel + "; customer="
                + (customer == null ? "?" : customer.getRemoteId())
                + "; dryRun=" + dryRun + " (no email SaaS)";

        Map<String, Object> summary = parseJson(p.getSummaryJson());
        summary.put("delivered", !dryRun);
        summary.put("deliveredAt", deliveredAt.toString());
        summary.put("deliveryChannel", channel);
        summary.put("deliveryDetail", detail);

        if (!dryRun) {
            p.setSummaryJson(toJson(summary));
            packRepository.save(p);
            auditService.record("MSSP_PACK_DELIVER", actor, "MsspEvidencePack",
                    p.getId().toString(), detail, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packId", p.getId().toString());
        out.put("dryRun", dryRun);
        out.put("delivered", !dryRun);
        out.put("channel", channel);
        out.put("detail", detail);
        out.put("cue", dryRun
                ? "Delivery dry-run — set dryRun:false to mark delivered (no email SaaS)"
                : "MSSP pack marked delivered — manual/export channel only (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> sync = syncCustomers(
                Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);

        List<Map<String, Object>> results = new ArrayList<>();
        int generated = 0;
        for (MsspCustomerEntity c : customersFor(tenantId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("customerId", c.getId().toString());
            row.put("customerName", c.getName());
            if (dryRun) {
                Map<String, Object> preview = buildPackJson(c, "FULL", Instant.now());
                row.put("wouldGenerate", true);
                row.put("artifactCount", preview.get("artifactCount"));
            } else {
                Map<String, Object> packJson = buildPackJson(c, "FULL", Instant.now());
                MsspEvidencePackEntity pack = persistPack(c, "FULL", packJson, Instant.now());
                generated++;
                row.put("packId", pack.getId().toString());
                row.put("status", pack.getStatus());
            }
            results.add(row);
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, (Integer) sync.get("upserted"), generated, 0,
                "customers=" + results.size(), actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("customersUpserted", sync.get("upserted"));
        out.put("packsGenerated", generated);
        out.put("items", results);
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would sync customers + generate FULL pack per customer"
                : "MSSP pull-mapped complete (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<MsspCustomerEntity> customers = customersFor(tenantId);
        int active = 0, withPack = 0, overdueCustomers = 0;
        Instant now = Instant.now();
        Instant staleThreshold = now.minus(Duration.ofDays(30));

        for (MsspCustomerEntity c : customers) {
            if (!"ACTIVE".equals(c.getStatus())) continue;
            active++;
            List<MsspEvidencePackEntity> customerPacks =
                    packRepository.findByCustomerIdOrderByGeneratedAtDesc(c.getId());
            boolean hasReady = false;
            boolean stale = true;
            for (MsspEvidencePackEntity p : customerPacks) {
                if ("READY".equals(p.getStatus())) {
                    hasReady = true;
                    if (p.getGeneratedAt() != null && p.getGeneratedAt().isAfter(staleThreshold)) {
                        stale = false;
                    }
                }
            }
            if (hasReady) withPack++;
            if (hasReady && stale) overdueCustomers++;
        }

        double score = active == 0 ? 0.0 : Math.round(100.0 * withPack / active * 10.0) / 10.0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("customersTotal", customers.size());
        out.put("customersActive", active);
        out.put("customersWithReadyPack", withPack);
        out.put("customersOverdue", overdueCustomers);
        out.put("packsReady", packRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc().stream()
                .filter(p -> "READY".equals(p.getStatus())).count());
        out.put("wave", 132);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> buildPackJson(MsspCustomerEntity customer, String packType, Instant now) {
        UUID customerTenantId = customer.getCustomerTenantId();
        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("wave", 132);
        pack.put("packType", packType);
        pack.put("generatedAt", now.toString());
        pack.put("expiresAt", now.plus(Duration.ofDays(90)).toString());

        Map<String, Object> customerMeta = customerView(customer);
        customerMeta.put("customerTenantId", customerTenantId.toString());
        pack.put("customer", customerMeta);

        Map<String, Object> metrics = scopedMetrics(customerTenantId, customer);
        pack.put("metrics", metrics);

        List<Map<String, Object>> artifacts = new ArrayList<>();
        artifacts.add(Map.of("type", "customer-meta", "source", "mssp-customer"));
        artifacts.add(Map.of("type", "findings-summary", "source", "finding-repository"));
        artifacts.add(Map.of("type", "scan-summary", "source", "scan-job-repository"));

        if ("CRA".equals(packType) || "FULL".equals(packType)) {
            Map<String, Object> cra = safeCraReadiness(customerTenantId);
            if (!cra.isEmpty()) {
                pack.put("craReadiness", cra);
                artifacts.add(Map.of("type", "cra-readiness", "source", "wave127"));
            }
        }
        if ("BLIND_SPOT".equals(packType) || "FULL".equals(packType)) {
            Map<String, Object> blindSpot = safeBlindSpot(customerTenantId);
            if (!blindSpot.isEmpty()) {
                pack.put("blindSpot", blindSpot);
                artifacts.add(Map.of("type", "blind-spot-scorecard", "source", "wave128"));
            }
        }
        if ("EXECUTIVE".equals(packType) || "FULL".equals(packType)) {
            Map<String, Object> leadership = safeLeadership(customerTenantId);
            if (!leadership.isEmpty()) {
                pack.put("leadership", leadership);
                artifacts.add(Map.of("type", "leadership-board-pack", "source", "wave27"));
            }
        }

        pack.put("artifacts", artifacts);
        pack.put("artifactCount", artifacts.size());
        pack.put("cue", CUE);
        return pack;
    }

    private Map<String, Object> scopedMetrics(UUID customerTenantId, MsspCustomerEntity customer) {
        long critical = findingRepository.countByTenantIdAndSeverity(customerTenantId, Severity.CRITICAL);
        long high = findingRepository.countByTenantIdAndSeverity(customerTenantId, Severity.HIGH);
        long medium = findingRepository.countByTenantIdAndSeverity(customerTenantId, Severity.MEDIUM);
        long low = findingRepository.countByTenantIdAndSeverity(customerTenantId, Severity.LOW);
        int scans = scanJobRepository.findByTenantIdOrderByCreatedAtDesc(customerTenantId).size();

        boolean seeded = critical + high + medium + low == 0 && scans == 0;
        if (seeded) {
            int seedBase = Math.abs(customer.getRemoteId().hashCode() % 50) + 10;
            critical = seedBase / 10;
            high = seedBase / 5;
            medium = seedBase;
            low = seedBase * 2;
            scans = seedBase / 3 + 1;
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("customerTenantId", customerTenantId.toString());
        out.put("findingsCritical", critical);
        out.put("findingsHigh", high);
        out.put("findingsMedium", medium);
        out.put("findingsLow", low);
        out.put("findingsTotal", critical + high + medium + low);
        out.put("scanCount", scans);
        out.put("seeded", seeded);
        out.put("scopeNote", seeded
                ? "No live tenant data — lab seed counts used (air-gap friendly)"
                : "Scoped by customerTenantId via X-Tenant-Id soft tenant");
        return out;
    }

    private Map<String, Object> safeCraReadiness(UUID customerTenantId) {
        if (craEvidenceService == null) return Map.of();
        try {
            Map<String, Object> r = craEvidenceService.readiness(customerTenantId);
            Map<String, Object> slim = new LinkedHashMap<>();
            slim.put("scorePercent", r.get("scorePercent"));
            slim.put("obligationsTotal", r.get("obligationsTotal"));
            slim.put("obligationsMet", r.get("obligationsMet"));
            slim.put("gapCount", r.get("gapCount"));
            slim.put("cue", r.get("cue"));
            return slim;
        } catch (Exception ignored) {
            return Map.of("cue", "CRA readiness unavailable for customer tenant");
        }
    }

    private Map<String, Object> safeBlindSpot(UUID customerTenantId) {
        if (blindSpotCoverageService == null) return Map.of();
        try {
            Map<String, Object> r = blindSpotCoverageService.summary(customerTenantId);
            Map<String, Object> slim = new LinkedHashMap<>();
            slim.put("blindSpotScore", r.get("blindSpotScore"));
            slim.put("grade", r.get("grade"));
            slim.put("driverCount", r.get("driverCount"));
            slim.put("cue", r.get("cue"));
            return slim;
        } catch (Exception ignored) {
            return Map.of("cue", "Blind-spot scorecard unavailable for customer tenant");
        }
    }

    private Map<String, Object> safeLeadership(UUID customerTenantId) {
        if (leadershipScorecardService == null) return Map.of();
        try {
            Map<String, Object> r = leadershipScorecardService.boardPack(customerTenantId);
            Map<String, Object> slim = new LinkedHashMap<>();
            slim.put("generatedAt", r.get("generatedAt"));
            slim.put("maturityScore", r.get("maturityScore"));
            slim.put("sections", r.get("sections"));
            slim.put("cue", r.get("cue"));
            return slim;
        } catch (Exception ignored) {
            return Map.of("cue", "Leadership board-pack unavailable for customer tenant");
        }
    }

    private MsspEvidencePackEntity persistPack(MsspCustomerEntity customer, String packType,
                                               Map<String, Object> packJson, Instant now) {
        MsspEvidencePackEntity row = new MsspEvidencePackEntity();
        row.setId(UUID.randomUUID());
        row.setCustomerId(customer.getId());
        row.setPackType(packType);
        row.setTitle(customer.getName() + " — " + packType + " evidence pack");
        row.setStatus("READY");
        row.setArtifactCount((Integer) packJson.get("artifactCount"));
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("customerId", customer.getId().toString());
        summary.put("customerName", customer.getName());
        summary.put("packType", packType);
        summary.put("artifactCount", row.getArtifactCount());
        summary.put("generatedAt", now.toString());
        row.setSummaryJson(toJson(summary));
        row.setExportJson(toJson(packJson));
        row.setGeneratedAt(now);
        row.setExpiresAt(now.plus(Duration.ofDays(90)));
        row.setSource("GENERATED");
        row.setCreatedAt(now);
        return packRepository.save(row);
    }

    private MsspCustomerEntity upsertCustomer(UUID tenantId, Map<String, Object> seed, String source) {
        String remoteId = String.valueOf(seed.get("remoteId"));
        MsspCustomerEntity e = customerRepository.findByTenantIdAndRemoteId(tenantId, remoteId)
                .orElseGet(() -> {
                    MsspCustomerEntity n = new MsspCustomerEntity();
                    n.setId(UUID.randomUUID());
                    n.setTenantId(tenantId);
                    n.setRemoteId(remoteId);
                    n.setCreatedAt(Instant.now());
                    return n;
                });
        e.setCustomerTenantId((UUID) seed.get("customerTenantId"));
        e.setName(String.valueOf(seed.get("name")));
        e.setTier(String.valueOf(seed.get("tier")));
        e.setStatus(String.valueOf(seed.get("status")));
        e.setContactEmail(String.valueOf(seed.get("contactEmail")));
        e.setNotes(String.valueOf(seed.get("notes")));
        e.setSource(source);
        e.setUpdatedAt(Instant.now());
        return customerRepository.save(e);
    }

    private List<Map<String, Object>> seedCustomers() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(seedRow("acme-bank", "Acme Bank", "STANDARD", TENANT_ACME,
                "security@acme-bank.example", "Retail banking MSSP customer (lab)"));
        out.add(seedRow("city-hospital", "City Hospital", "PREMIUM", TENANT_HOSPITAL,
                "ciso@city-hospital.example", "Healthcare MSSP customer (lab)"));
        out.add(seedRow("logistics-iot", "Logistics IoT Corp", "TRIAL", TENANT_LOGISTICS,
                "ops@logistics-iot.example", "IoT logistics MSSP customer (lab)"));
        return out;
    }

    private Map<String, Object> seedRow(String remoteId, String name, String tier,
                                        UUID customerTenantId, String email, String notes) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("remoteId", remoteId);
        row.put("name", name);
        row.put("tier", tier);
        row.put("status", "ACTIVE");
        row.put("customerTenantId", customerTenantId);
        row.put("contactEmail", email);
        row.put("notes", notes);
        return row;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "mssp-customer" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        return applicationRepository.save(app);
    }

    private List<MsspCustomerEntity> customersFor(UUID tenantId) {
        if (tenantId == null) return customerRepository.findAllByOrderByNameAsc();
        List<MsspCustomerEntity> t = customerRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return customerRepository.findAllByOrderByNameAsc();
    }

    private List<MsspEvidencePackEntity> packsForCustomers(List<MsspCustomerEntity> customers) {
        java.util.Set<UUID> ids = new java.util.LinkedHashSet<>();
        for (MsspCustomerEntity c : customers) ids.add(c.getId());
        List<MsspEvidencePackEntity> out = new ArrayList<>();
        for (MsspEvidencePackEntity p : packRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc()) {
            if (ids.contains(p.getCustomerId())) out.add(p);
        }
        return out;
    }

    private Map<String, Object> customerView(MsspCustomerEntity c) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", c.getId().toString());
        out.put("remoteId", c.getRemoteId());
        out.put("name", c.getName());
        out.put("tier", c.getTier());
        out.put("status", c.getStatus());
        out.put("customerTenantId", c.getCustomerTenantId() == null ? null : c.getCustomerTenantId().toString());
        out.put("contactEmail", c.getContactEmail());
        out.put("applicationId", c.getApplicationId() == null ? null : c.getApplicationId().toString());
        out.put("bound", c.getApplicationId() != null);
        out.put("notes", c.getNotes());
        out.put("source", c.getSource());
        out.put("createdAt", c.getCreatedAt() == null ? null : c.getCreatedAt().toString());
        out.put("updatedAt", c.getUpdatedAt() == null ? null : c.getUpdatedAt().toString());
        return out;
    }

    private Map<String, Object> packView(MsspEvidencePackEntity p) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", p.getId().toString());
        out.put("customerId", p.getCustomerId().toString());
        out.put("packType", p.getPackType());
        out.put("title", p.getTitle());
        out.put("status", p.getStatus());
        out.put("artifactCount", p.getArtifactCount());
        out.put("generatedAt", p.getGeneratedAt() == null ? null : p.getGeneratedAt().toString());
        out.put("expiresAt", p.getExpiresAt() == null ? null : p.getExpiresAt().toString());
        out.put("source", p.getSource());
        out.put("createdAt", p.getCreatedAt() == null ? null : p.getCreatedAt().toString());
        return out;
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<MsspSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAll().stream()
                .sorted((a, b) -> b.getCreatedAt().compareTo(a.getCreatedAt())).toList()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (MsspSyncRunEntity r : runs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("upserted", r.getUpserted());
            row.put("pulled", r.getPulled());
            row.put("createdAt", r.getCreatedAt().toString());
            out.add(row);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String detail, String actor) {
        MsspSyncRunEntity run = new MsspSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setUpserted(upserted);
        run.setPulled(pulled);
        run.setBound(bound);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseJson(String json) {
        if (json == null || json.isBlank()) return new LinkedHashMap<>();
        try {
            return mapper.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of("raw", json);
        }
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
