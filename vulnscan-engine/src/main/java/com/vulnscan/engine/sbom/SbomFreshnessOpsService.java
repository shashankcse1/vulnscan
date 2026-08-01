package com.vulnscan.engine.sbom;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.policy.AnalysisPolicyService;
import com.vulnscan.engine.service.ScanService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 50 — SBOM freshness ops: inventory vs maxSbomAgeDays, stale reeval, compare delta.
 */
@Service
public class SbomFreshnessOpsService {

    private final SbomRepository sbomRepository;
    private final FindingRepository findingRepository;
    private final AnalysisPolicyService analysisPolicyService;
    private final SbomReevalService sbomReevalService;
    private final ScanService scanService;
    private final AuditService auditService;

    public SbomFreshnessOpsService(SbomRepository sbomRepository,
                                   FindingRepository findingRepository,
                                   AnalysisPolicyService analysisPolicyService,
                                   SbomReevalService sbomReevalService,
                                   ScanService scanService,
                                   AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.findingRepository = findingRepository;
        this.analysisPolicyService = analysisPolicyService;
        this.sbomReevalService = sbomReevalService;
        this.scanService = scanService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> overview(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        int maxAge = maxAgeDays(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        int stale = 0, fresh = 0, neverReeval = 0;
        for (SbomEntity s : newest(cap)) {
            Map<String, Object> row = freshnessRow(s, maxAge);
            if (Boolean.TRUE.equals(row.get("stale"))) stale++;
            else fresh++;
            if (s.getLastReevalAt() == null) neverReeval++;
            items.add(row);
        }
        items.sort(Comparator.comparing((Map<String, Object> m) ->
                ((Number) m.getOrDefault("ageDays", 0)).longValue()).reversed());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("maxSbomAgeDays", maxAge);
        out.put("count", items.size());
        out.put("stale", stale);
        out.put("fresh", fresh);
        out.put("neverReeval", neverReeval);
        out.put("items", items);
        out.put("cue", "SBOM freshness inventory vs analysis policy maxSbomAgeDays");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> freshness(UUID sbomId, UUID tenantId) {
        SbomEntity s = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
        int maxAge = maxAgeDays(tenantId);
        Map<String, Object> row = freshnessRow(s, maxAge);
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("sbomId", sbomId.toString());
        Map<String, Object> eval = analysisPolicyService.evaluate(List.of(), tenantId, ctx);
        row.put("policyPassed", eval.get("passed"));
        row.put("sbomStale", eval.get("sbomStale"));
        row.put("violations", eval.get("violations"));
        row.put("cue", "Single SBOM freshness + analysis policy evaluate");
        return row;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> stale(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 100));
        int maxAge = maxAgeDays(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SbomEntity s : newest(200)) {
            Map<String, Object> row = freshnessRow(s, maxAge);
            if (!Boolean.TRUE.equals(row.get("stale"))) continue;
            items.add(row);
            if (items.size() >= cap) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("maxSbomAgeDays", maxAge);
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Stale SBOMs exceeding maxSbomAgeDays (or never re-evaluated past threshold)");
        return out;
    }

    @Transactional
    public Map<String, Object> reevalStale(UUID tenantId, int limit, String actor) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, Object> staleList = stale(tenantId, cap);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) staleList.get("items");
        List<Map<String, Object>> results = new ArrayList<>();
        int findings = 0;
        for (Map<String, Object> item : items) {
            UUID id = UUID.fromString(String.valueOf(item.get("id")));
            Map<String, Object> one = sbomReevalService.reevaluate(id);
            findings += ((Number) one.getOrDefault("osvFindings", 0)).intValue();
            results.add(one);
        }
        auditService.record("SBOM_REEVAL_STALE", actor, "Sbom", "batch",
                "reevaluated=" + results.size(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reevaluated", results.size());
        out.put("osvFindings", findings);
        out.put("results", results);
        out.put("cue", "Re-evaluated only stale SBOMs per maxSbomAgeDays");
        return out;
    }

    /**
     * Re-eval one SBOM and return finding fingerprint delta vs previous reeval/origin scan.
     */
    @Transactional
    public Map<String, Object> reevalCompare(UUID sbomId, String actor) {
        SbomEntity s = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));
        Set<String> before = fingerprintsForSbom(s);
        Map<String, Object> reeval = sbomReevalService.reevaluate(sbomId);
        String newScanId = String.valueOf(reeval.get("scanId"));
        Set<String> after = new LinkedHashSet<>();
        for (FindingEntity f : scanService.findings(UUID.fromString(newScanId))) {
            if (f.getFingerprint() != null) after.add(f.getFingerprint());
        }
        List<String> added = new ArrayList<>();
        List<String> removed = new ArrayList<>();
        for (String fp : after) {
            if (!before.contains(fp)) added.add(fp);
        }
        for (String fp : before) {
            if (!after.contains(fp)) removed.add(fp);
        }
        auditService.record("SBOM_REEVAL_COMPARE", actor, "Sbom", sbomId.toString(),
                "added=" + added.size() + " removed=" + removed.size());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomId", sbomId.toString());
        out.put("scanId", newScanId);
        out.put("beforeCount", before.size());
        out.put("afterCount", after.size());
        out.put("addedCount", added.size());
        out.put("removedCount", removed.size());
        out.put("added", added.stream().limit(40).toList());
        out.put("removed", removed.stream().limit(40).toList());
        out.put("reeval", reeval);
        out.put("cue", "SBOM reeval compare — fingerprint delta vs prior findings");
        return out;
    }

    private Set<String> fingerprintsForSbom(SbomEntity s) {
        Set<String> fps = new LinkedHashSet<>();
        if (s.getScanJobId() != null) {
            for (FindingEntity f : findingRepository.findByScanJobId(s.getScanJobId())) {
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                if (f.getFingerprint() != null) fps.add(f.getFingerprint());
            }
        }
        return fps;
    }

    private List<SbomEntity> newest(int limit) {
        return sbomRepository.findAll().stream()
                .sorted(Comparator.comparing(SbomEntity::getCreatedAt,
                        Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(limit)
                .toList();
    }

    private Map<String, Object> freshnessRow(SbomEntity s, int maxAgeDays) {
        Instant anchor = s.getLastReevalAt() != null ? s.getLastReevalAt() : s.getCreatedAt();
        long ageDays = 0;
        if (anchor != null) {
            ageDays = Math.max(0, ChronoUnit.DAYS.between(anchor, Instant.now()));
        }
        boolean stale = maxAgeDays >= 0 && ageDays > maxAgeDays;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId().toString());
        m.put("target", s.getTarget());
        m.put("format", s.getFormat());
        m.put("applicationId", s.getApplicationId() == null ? null : s.getApplicationId().toString());
        m.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
        m.put("lastReevalAt", s.getLastReevalAt() == null ? null : s.getLastReevalAt().toString());
        m.put("ageDays", ageDays);
        m.put("maxSbomAgeDays", maxAgeDays);
        m.put("stale", stale);
        m.put("freshness", stale ? "STALE" : "FRESH");
        return m;
    }

    private int maxAgeDays(UUID tenantId) {
        Map<String, Object> policy = analysisPolicyService.get(tenantId);
        Object v = policy.get("maxSbomAgeDays");
        if (v instanceof Number n) return Math.max(0, n.intValue());
        if (v != null && !String.valueOf(v).isBlank() && !"null".equalsIgnoreCase(String.valueOf(v))) {
            try {
                return Math.max(0, Integer.parseInt(String.valueOf(v)));
            } catch (Exception ignored) {
            }
        }
        return 90; // default freshness window when unset
    }
}
