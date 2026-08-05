package com.vulnscan.engine.mssp;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.MsspCustomerEntity;
import com.vulnscan.core.entity.MsspEuScorecardEntity;
import com.vulnscan.core.entity.MsspEuScorecardSyncRunEntity;
import com.vulnscan.core.entity.MsspEvidencePackEntity;
import com.vulnscan.core.repository.MsspCustomerRepository;
import com.vulnscan.core.repository.MsspEuScorecardRepository;
import com.vulnscan.core.repository.MsspEuScorecardSyncRunRepository;
import com.vulnscan.core.repository.MsspEvidencePackRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.EuComplianceReadinessService;
import com.vulnscan.engine.tenant.TenantAccessGuard;
import org.springframework.beans.factory.ObjectProvider;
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
 * Wave 154 — MSSP per-customer EU compliance scorecard lite.
 * Per Wave 132 customer, compute/persist EU readiness-style scorecard (CRA/CVD/NIS2/DORA cues).
 * Not full MSSP portal SaaS / not encrypted multi-tenant isolation product.
 */
@Service
public class MsspEuScorecardService {

    public static final String CUE =
            "MSSP EU scorecard lite — not full MSSP portal SaaS / not encrypted multi-tenant isolation product";

    private static final String[] MODULE_CODES = {"CRA", "CVD", "NIS2", "DORA"};

    private final MsspCustomerRepository customerRepository;
    private final MsspEvidencePackRepository packRepository;
    private final MsspEuScorecardRepository scorecardRepository;
    private final MsspEuScorecardSyncRunRepository syncRunRepository;
    private final MsspEvidencePackService msspEvidencePackService;
    private final ObjectProvider<EuComplianceReadinessService> readinessServiceProvider;
    private final AuditService auditService;
    private final TenantAccessGuard tenantAccessGuard;
    private final ObjectMapper mapper = new ObjectMapper();

    public MsspEuScorecardService(MsspCustomerRepository customerRepository,
                                  MsspEvidencePackRepository packRepository,
                                  MsspEuScorecardRepository scorecardRepository,
                                  MsspEuScorecardSyncRunRepository syncRunRepository,
                                  MsspEvidencePackService msspEvidencePackService,
                                  ObjectProvider<EuComplianceReadinessService> readinessServiceProvider,
                                  AuditService auditService,
                                  TenantAccessGuard tenantAccessGuard) {
        this.customerRepository = customerRepository;
        this.packRepository = packRepository;
        this.scorecardRepository = scorecardRepository;
        this.syncRunRepository = syncRunRepository;
        this.msspEvidencePackService = msspEvidencePackService;
        this.readinessServiceProvider = readinessServiceProvider;
        this.auditService = auditService;
        this.tenantAccessGuard = tenantAccessGuard;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, UUID customerId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        Set<UUID> customerIds = customerIdSet(tenantId, customerId);

        List<Map<String, Object>> items = new ArrayList<>();
        for (MsspEuScorecardEntity s : scorecardsFor(tenantId)) {
            if (!customerIds.isEmpty() && !customerIds.contains(s.getCustomerId())) continue;
            if (st != null && !st.equals(s.getStatus())) continue;
            items.add(scorecardView(s));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 154);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<MsspCustomerEntity> customers = customersFor(tenantId);
        List<MsspEuScorecardEntity> scorecards = scorecardsForCustomers(customers);
        int ready = 0, draft = 0;
        double scoreSum = 0.0;
        int scored = 0;
        for (MsspEuScorecardEntity s : scorecards) {
            if ("READY".equals(s.getStatus())) {
                ready++;
                scoreSum += s.getScorePercent();
                scored++;
            } else if ("DRAFT".equals(s.getStatus())) {
                draft++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("customers", customers.size());
        out.put("scorecards", scorecards.size());
        out.put("scorecardsReady", ready);
        out.put("scorecardsDraft", draft);
        out.put("avgScorePercent", scored == 0 ? 0.0 : round(scoreSum / scored));
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 154);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        List<MsspCustomerEntity> customers = customersFor(tenantId);
        int active = 0, withReady = 0, belowC = 0;
        double scoreSum = 0.0;
        Instant now = Instant.now();

        for (MsspCustomerEntity c : customers) {
            if (!"ACTIVE".equals(c.getStatus())) continue;
            active++;
            MsspEuScorecardEntity latest = scorecardRepository
                    .findFirstByCustomerIdOrderByGeneratedAtDesc(c.getId()).orElse(null);
            if (latest != null && "READY".equals(latest.getStatus())) {
                withReady++;
                scoreSum += latest.getScorePercent();
                if (latest.getScorePercent() < 70.0) belowC++;
            }
        }

        double portfolioScore = withReady == 0 ? 0.0 : round(scoreSum / withReady);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", portfolioScore);
        out.put("grade", gradeFor(portfolioScore));
        out.put("customersTotal", customers.size());
        out.put("customersActive", active);
        out.put("customersWithReadyScorecard", withReady);
        out.put("customersBelowGradeC", belowC);
        out.put("scorecardsReady", scorecardRepository.countByStatus("READY"));
        out.put("generatedAt", now.toString());
        out.put("wave", 154);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> customerSync = msspEvidencePackService.syncCustomers(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);

        List<Map<String, Object>> seeded = new ArrayList<>();
        int upserted = 0;
        if (!dryRun) {
            for (MsspCustomerEntity c : customersFor(tenantId)) {
                MsspEuScorecardEntity existing = scorecardRepository
                        .findFirstByCustomerIdOrderByGeneratedAtDesc(c.getId()).orElse(null);
                if (existing != null) continue;

                MsspEuScorecardEntity row = seedDraftScorecard(c, tenantId);
                seeded.add(scorecardView(row));
                upserted++;
            }
        }

        recordRun(tenantId, forceSeed ? "scorecard-forceSeed" : "scorecard-sync",
                dryRun, upserted, 0, "customers=" + customerSync.get("upserted"), actor);
        auditService.record("MSSP_EU_SCORECARD_SYNC", actor, "MsspEuScorecard", null,
                "seeded=" + upserted, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("customersUpserted", customerSync.get("upserted"));
        out.put("scorecardsSeeded", dryRun ? 0 : upserted);
        out.put("items", dryRun ? List.of() : seeded);
        out.put("cue", dryRun
                ? "MSSP EU scorecard sync dry-run — set dryRun:false"
                : "MSSP customers synced + DRAFT scorecards seeded (" + CUE + ")");
        return out;
    }

    @Transactional
    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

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
            Map<String, Object> computed = computeScorecard(customer, now);
            if (dryRun) {
                Map<String, Object> preview = new LinkedHashMap<>();
                preview.put("customerId", customer.getId().toString());
                preview.put("customerName", customer.getName());
                preview.put("scorePercent", computed.get("scorePercent"));
                preview.put("grade", computed.get("grade"));
                preview.put("dryRun", true);
                generated.add(preview);
            } else {
                MsspEuScorecardEntity row = persistScorecard(customer, tenantId, computed, now);
                generated.add(scorecardView(row));
            }
        }

        if (!dryRun) {
            recordRun(tenantId, "generate", false, 0, generated.size(),
                    "scorecards=" + generated.size(), actor);
            auditService.record("MSSP_EU_SCORECARD_GENERATE", actor, "MsspEuScorecard", null,
                    "generated=" + generated.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("generated", generated.size());
        out.put("items", generated);
        out.put("cue", dryRun
                ? "MSSP EU scorecard generate dry-run — set dryRun:false to persist"
                : "MSSP EU scorecards generated (" + CUE + ")");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID id, UUID tenantId) {
        MsspEuScorecardEntity s = scorecardRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("MSSP EU scorecard not found"));
        tenantAccessGuard.assertSameTenant(tenantId, s.getTenantId());
        Map<String, Object> out = scorecardView(s);
        out.put("modules", parseJsonList(s.getModulesJson()));
        out.put("gaps", parseJsonList(s.getGapsJson()));
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID id, UUID tenantId) {
        MsspEuScorecardEntity s = scorecardRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("MSSP EU scorecard not found"));
        tenantAccessGuard.assertSameTenant(tenantId, s.getTenantId());
        MsspCustomerEntity customer = customerRepository.findById(s.getCustomerId()).orElse(null);

        Map<String, Object> export = new LinkedHashMap<>();
        export.put("format", "MSSP_EU_SCORECARD_EXPORT");
        export.put("wave", 154);
        export.put("generatedAt", s.getGeneratedAt() == null ? null : s.getGeneratedAt().toString());
        export.put("customerId", s.getCustomerId().toString());
        export.put("customerRemoteId", s.getCustomerRemoteId());
        export.put("customerName", customer == null ? null : customer.getName());
        export.put("customerTier", customer == null ? null : customer.getTier());
        export.put("scorePercent", s.getScorePercent());
        export.put("grade", s.getGrade());
        export.put("modules", parseJsonList(s.getModulesJson()));
        export.put("gaps", parseJsonList(s.getGapsJson()));
        export.put("scoringFormula",
                "average(CRA,CVD,NIS2,DORA); pack-type boosts; optional Wave 135 readiness per customerTenantId");
        export.put("cue", CUE);

        Map<String, Object> out = scorecardView(s);
        out.put("status", s.getStatus());
        out.put("export", export);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> syncResult = sync(
                Map.of("forceSeed", forceSeed, "dryRun", dryRun), tenantId, actor);

        Map<String, Object> genResult = Map.of("skipped", true);
        if (!dryRun) {
            genResult = generate(Map.of("dryRun", false), tenantId, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sync", syncResult);
        out.put("generate", genResult);
        out.put("readiness", dryRun ? Map.of("cue", "dry-run — evaluate after commit") : readiness(tenantId));
        out.put("cue", dryRun
                ? "Would sync customers + seed DRAFT scorecards + generate READY scorecards"
                : "MSSP EU scorecard pull-mapped complete (" + CUE + ")");
        return out;
    }

    // --- scoring ---

    private Map<String, Object> computeScorecard(MsspCustomerEntity customer, Instant now) {
        List<MsspEvidencePackEntity> packs = packRepository.findByCustomerIdOrderByGeneratedAtDesc(customer.getId());
        Set<String> packTypes = new LinkedHashSet<>();
        for (MsspEvidencePackEntity p : packs) {
            if ("READY".equals(p.getStatus())) packTypes.add(p.getPackType());
        }

        Map<String, Double> liveScores = liveModuleScores(customer.getCustomerTenantId());
        List<Map<String, Object>> modules = new ArrayList<>();
        List<Map<String, Object>> gaps = new ArrayList<>();
        double sum = 0.0;

        for (String code : MODULE_CODES) {
            double score = scoreModule(code, customer, packTypes, liveScores);
            String status = moduleStatus(score);
            Map<String, Object> mod = new LinkedHashMap<>();
            mod.put("code", code);
            mod.put("title", moduleTitle(code));
            mod.put("status", status);
            mod.put("scorePercent", score);
            mod.put("source", liveScores.containsKey(code) ? "wave135-readiness" : "lab-heuristic");
            modules.add(mod);
            sum += score;

            if ("PARTIAL".equals(status) || "MISSING".equals(status)) {
                Map<String, Object> gap = new LinkedHashMap<>();
                gap.put("module", code);
                gap.put("code", "MODULE_" + status);
                gap.put("scorePercent", score);
                gap.put("message", code + " below READY threshold for customer " + customer.getRemoteId());
                gaps.add(gap);
            }
        }

        double composite = round(sum / MODULE_CODES.length);
        String grade = gradeFor(composite);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", composite);
        out.put("grade", grade);
        out.put("modules", modules);
        out.put("gaps", gaps);
        out.put("packTypes", new ArrayList<>(packTypes));
        out.put("computedAt", now.toString());
        return out;
    }

    private double scoreModule(String code, MsspCustomerEntity customer,
                               Set<String> packTypes, Map<String, Double> liveScores) {
        if (liveScores.containsKey(code)) {
            return round(liveScores.get(code));
        }

        double base = tierBase(customer.getTier());
        int hash = Math.abs(customer.getRemoteId().hashCode() % 12);
        base += hash - 6;

        if (packTypes.contains("FULL")) base += 5.0;
        if (packTypes.contains("CRA") && "CRA".equals(code)) base += 12.0;
        if (packTypes.contains("EXECUTIVE") && "DORA".equals(code)) base += 8.0;
        if (packTypes.contains("BLIND_SPOT") && "NIS2".equals(code)) base += 6.0;
        if (packTypes.contains("AUDITOR") && "CVD".equals(code)) base += 7.0;

        switch (code) {
            case "CRA" -> base += "PREMIUM".equals(customer.getTier()) ? 5.0 : 0.0;
            case "CVD" -> base += customer.getRemoteId().contains("hospital") ? 4.0 : 0.0;
            case "NIS2" -> base += customer.getRemoteId().contains("hospital") ? 8.0 : 2.0;
            case "DORA" -> base += customer.getRemoteId().contains("bank") ? 10.0 : 0.0;
            default -> { }
        }

        return round(Math.max(0.0, Math.min(100.0, base)));
    }

    private Map<String, Double> liveModuleScores(UUID customerTenantId) {
        Map<String, Double> out = new LinkedHashMap<>();
        EuComplianceReadinessService svc = readinessServiceProvider.getIfAvailable();
        if (svc == null || customerTenantId == null) return out;
        try {
            Map<String, Object> r = svc.readiness(customerTenantId);
            putIfPresent(out, "CRA", r.get("craScore"));
            putIfPresent(out, "CVD", r.get("cvdScore"));
            putIfPresent(out, "NIS2", r.get("nis2Score"));
            putIfPresent(out, "DORA", r.get("doraScore"));
        } catch (Exception ignored) {
            // lab heuristic fallback
        }
        return out;
    }

    private static void putIfPresent(Map<String, Double> out, String code, Object val) {
        if (val instanceof Number n) out.put(code, n.doubleValue());
    }

    private static double tierBase(String tier) {
        if ("PREMIUM".equals(tier)) return 82.0;
        if ("TRIAL".equals(tier)) return 58.0;
        return 72.0;
    }

    private static String moduleStatus(double score) {
        if (score >= 80.0) return "READY";
        if (score >= 50.0) return "PARTIAL";
        return "MISSING";
    }

    private static String moduleTitle(String code) {
        return switch (code) {
            case "CRA" -> "CRA/NIS2 evidence (Wave 127)";
            case "CVD" -> "CRA CVD disclosure (Wave 133)";
            case "NIS2" -> "NIS2 incident notification (Wave 138)";
            case "DORA" -> "DORA Register of Information (Wave 134)";
            default -> code;
        };
    }

    private MsspEuScorecardEntity seedDraftScorecard(MsspCustomerEntity customer, UUID tenantId) {
        Instant now = Instant.now();
        MsspEuScorecardEntity row = new MsspEuScorecardEntity();
        row.setId(UUID.randomUUID());
        row.setTenantId(tenantId);
        row.setCustomerId(customer.getId());
        row.setCustomerRemoteId(customer.getRemoteId());
        row.setScorePercent(0.0);
        row.setGrade("F");
        row.setModulesJson(toJson(List.of()));
        row.setGapsJson(toJson(List.of()));
        row.setStatus("DRAFT");
        row.setSource("SEED");
        row.setGeneratedAt(now);
        row.setCreatedAt(now);
        row.setUpdatedAt(now);
        return scorecardRepository.save(row);
    }

    private MsspEuScorecardEntity persistScorecard(MsspCustomerEntity customer, UUID tenantId,
                                                   Map<String, Object> computed, Instant now) {
        MsspEuScorecardEntity row = scorecardRepository
                .findFirstByCustomerIdOrderByGeneratedAtDesc(customer.getId())
                .orElseGet(MsspEuScorecardEntity::new);
        if (row.getId() == null) {
            row.setId(UUID.randomUUID());
            row.setCreatedAt(now);
        }
        row.setTenantId(tenantId);
        row.setCustomerId(customer.getId());
        row.setCustomerRemoteId(customer.getRemoteId());
        row.setScorePercent(num(computed, "scorePercent"));
        row.setGrade(String.valueOf(computed.get("grade")));
        row.setModulesJson(toJson(computed.get("modules")));
        row.setGapsJson(toJson(computed.get("gaps")));
        row.setStatus("READY");
        row.setSource("GENERATED");
        row.setGeneratedAt(now);
        row.setUpdatedAt(now);
        return scorecardRepository.save(row);
    }

    // --- persistence helpers ---

    /** Wave 196 — no global fallback for a scoped caller: another MSSP's book of business stays hidden. */
    private List<MsspCustomerEntity> customersFor(UUID tenantId) {
        if (tenantId == null) return customerRepository.findAllByOrderByNameAsc();
        return customerRepository.findByTenantIdOrderByNameAsc(tenantId);
    }

    private List<MsspEuScorecardEntity> scorecardsFor(UUID tenantId) {
        if (tenantId == null) return scorecardRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc();
        return scorecardRepository.findByTenantIdOrderByGeneratedAtDescCreatedAtDesc(tenantId);
    }

    private List<MsspEuScorecardEntity> scorecardsForCustomers(List<MsspCustomerEntity> customers) {
        Set<UUID> ids = new LinkedHashSet<>();
        for (MsspCustomerEntity c : customers) ids.add(c.getId());
        List<MsspEuScorecardEntity> out = new ArrayList<>();
        for (MsspEuScorecardEntity s : scorecardRepository.findAllByOrderByGeneratedAtDescCreatedAtDesc()) {
            if (ids.contains(s.getCustomerId())) out.add(s);
        }
        return out;
    }

    private Set<UUID> customerIdSet(UUID tenantId, UUID customerId) {
        Set<UUID> ids = new LinkedHashSet<>();
        if (customerId != null) {
            ids.add(customerId);
            return ids;
        }
        for (MsspCustomerEntity c : customersFor(tenantId)) ids.add(c.getId());
        return ids;
    }

    private Map<String, Object> scorecardView(MsspEuScorecardEntity s) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", s.getId().toString());
        out.put("tenantId", s.getTenantId() == null ? null : s.getTenantId().toString());
        out.put("customerId", s.getCustomerId().toString());
        out.put("customerRemoteId", s.getCustomerRemoteId());
        out.put("scorePercent", s.getScorePercent());
        out.put("grade", s.getGrade());
        out.put("status", s.getStatus());
        out.put("source", s.getSource());
        out.put("generatedAt", s.getGeneratedAt() == null ? null : s.getGeneratedAt().toString());
        out.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
        out.put("updatedAt", s.getUpdatedAt() == null ? null : s.getUpdatedAt().toString());
        return out;
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<MsspEuScorecardSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAll().stream()
                .sorted((a, b) -> b.getCreatedAt().compareTo(a.getCreatedAt())).toList()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (MsspEuScorecardSyncRunEntity r : runs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("mode", r.getMode());
            row.put("dryRun", r.isDryRun());
            row.put("upserted", r.getUpserted());
            row.put("generated", r.getGenerated());
            row.put("createdAt", r.getCreatedAt().toString());
            out.add(row);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int generated, String detail, String actor) {
        MsspEuScorecardSyncRunEntity run = new MsspEuScorecardSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setUpserted(upserted);
        run.setGenerated(generated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> parseJsonList(String json) {
        if (json == null || json.isBlank()) return new ArrayList<>();
        try {
            Object o = mapper.readValue(json, Object.class);
            if (o instanceof List<?> list) {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Object item : list) {
                    if (item instanceof Map<?, ?> m) {
                        Map<String, Object> row = new LinkedHashMap<>();
                        m.forEach((k, v) -> row.put(String.valueOf(k), v));
                        out.add(row);
                    }
                }
                return out;
            }
        } catch (Exception ignored) {
            // fall through
        }
        return new ArrayList<>();
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (Exception e) {
            return "[]";
        }
    }

    private static double num(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v instanceof Number n) return n.doubleValue();
        if (v == null) return 0.0;
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0.0;
        }
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    /** Mirror Wave 135 grade bands without depending on package-private helpers. */
    private static String gradeFor(double score) {
        if (score >= 90.0) return "A";
        if (score >= 80.0) return "B";
        if (score >= 70.0) return "C";
        if (score >= 60.0) return "D";
        return "F";
    }
}
