package com.vulnscan.engine.orchestrator;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RiskWeightPolicyEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RiskWeightPolicyRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 53 — tenant RiskScorer weight CRUD, presets, preview, sample rescore.
 */
@Service
public class RiskWeightService {

    private final RiskWeightPolicyRepository repository;
    private final FindingRepository findingRepository;
    private final RiskScorer riskScorer;
    private final AuditService auditService;

    public RiskWeightService(RiskWeightPolicyRepository repository,
                             FindingRepository findingRepository,
                             RiskScorer riskScorer,
                             AuditService auditService) {
        this.repository = repository;
        this.findingRepository = findingRepository;
        this.riskScorer = riskScorer;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public RiskWeights effective(UUID tenantId) {
        RiskWeightPolicyEntity e = resolveOptional(tenantId);
        return e == null ? RiskWeights.defaults() : fromEntity(e);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID tenantId) {
        RiskWeightPolicyEntity e = resolveOptional(tenantId);
        RiskWeights w = e == null ? RiskWeights.defaults() : fromEntity(e);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("weights", w.toMap());
        out.put("defaults", RiskWeights.defaults().toMap());
        out.put("customized", e != null);
        out.put("updatedAt", e == null ? null : e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        out.put("updatedBy", e == null ? null : e.getUpdatedBy());
        out.put("formula", "clamp(1..100, severity × exposure × exploitability × agentGap × criticality × reachability)");
        out.put("cue", "Risk weights — PUT /risk/weights to customize; POST /risk/weights/preview for what-if");
        return out;
    }

    @Transactional
    public Map<String, Object> put(UUID tenantId, Map<String, Object> body, String actor) {
        RiskWeights next = RiskWeights.fromMap(body, effective(tenantId));
        RiskWeightPolicyEntity e = resolveOptional(tenantId);
        if (e == null) {
            e = new RiskWeightPolicyEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
            e.setName("default");
        }
        apply(e, next);
        e.setUpdatedAt(Instant.now());
        e.setUpdatedBy(actor);
        repository.save(e);
        auditService.record("RISK_WEIGHTS_UPDATED", actor, "RiskWeightPolicy", e.getId().toString(),
                "kev=" + next.kevBoost() + " public=" + next.exposurePublic());
        Map<String, Object> out = get(tenantId);
        out.put("saved", true);
        out.put("cue", "Risk weights saved — new scans use these multipliers");
        return out;
    }

    @Transactional
    public Map<String, Object> reset(UUID tenantId, String actor) {
        RiskWeightPolicyEntity e = resolveOptional(tenantId);
        if (e != null) {
            repository.delete(e);
            auditService.record("RISK_WEIGHTS_RESET", actor, "RiskWeightPolicy", e.getId().toString(), "defaults");
        }
        Map<String, Object> out = get(tenantId);
        out.put("reset", true);
        out.put("cue", "Risk weights reset to defaults");
        return out;
    }

    public Map<String, Object> presets() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("balanced", RiskWeights.defaults().toMap());
        out.put("exposureFirst", RiskWeights.fromMap(Map.of(
                "exposurePublic", 1.8, "exposureUnknown", 1.3, "reachable", 1.35), RiskWeights.defaults()).toMap());
        out.put("exploitFirst", RiskWeights.fromMap(Map.of(
                "kevBoost", 1.8, "epssMaxBoost", 0.7), RiskWeights.defaults()).toMap());
        out.put("agentGapFirst", RiskWeights.fromMap(Map.of(
                "agentGapCategory", 1.5, "agentGapTag", 1.4), RiskWeights.defaults()).toMap());
        out.put("cue", "Apply via PUT /risk/weights with a preset body, or POST /risk/weights/presets/{id}");
        return out;
    }

    @Transactional
    public Map<String, Object> applyPreset(UUID tenantId, String presetId, String actor) {
        Map<String, Object> all = presets();
        Object raw = all.get(presetId);
        if (!(raw instanceof Map<?, ?>)) {
            throw new IllegalArgumentException("Unknown preset: " + presetId
                    + " (balanced|exposureFirst|exploitFirst|agentGapFirst)");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> weights = (Map<String, Object>) raw;
        Map<String, Object> out = put(tenantId, weights, actor);
        out.put("preset", presetId);
        out.put("cue", "Preset " + presetId + " applied");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(UUID tenantId, Map<String, Object> body) {
        RiskWeights proposed = body != null && body.get("weights") instanceof Map<?, ?>
                ? RiskWeights.fromMap(castMap(body.get("weights")), effective(tenantId))
                : RiskWeights.fromMap(body, effective(tenantId));
        FindingDraft draft = sampleDraft(body);
        int withProposed = riskScorer.score(draft, criticality(body), proposed);
        int withCurrent = riskScorer.score(draft, criticality(body), effective(tenantId));
        int withDefaults = riskScorer.score(draft, criticality(body), RiskWeights.defaults());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("draft", describe(draft));
        out.put("proposedWeights", proposed.toMap());
        out.put("scoreProposed", withProposed);
        out.put("scoreCurrent", withCurrent);
        out.put("scoreDefaults", withDefaults);
        out.put("deltaVsCurrent", withProposed - withCurrent);
        out.put("cue", "What-if risk score — does not persist weights");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> rescoreSample(UUID tenantId, Map<String, Object> body) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 20;
        if (body != null && body.get("limit") != null) {
            try {
                limit = Math.min(100, Math.max(1, Integer.parseInt(String.valueOf(body.get("limit")))));
            } catch (NumberFormatException ignored) {
            }
        }
        RiskWeights w = effective(tenantId);
        List<FindingEntity> rows = findingRepository.findAll(PageRequest.of(0, limit)).getContent();
        List<Map<String, Object>> samples = new ArrayList<>();
        int raised = 0;
        int lowered = 0;
        for (FindingEntity f : rows) {
            FindingDraft d = toDraft(f);
            int next = riskScorer.score(d, 3, w);
            int prev = f.getRiskScore();
            int delta = next - prev;
            if (delta > 0) raised++;
            if (delta < 0) lowered++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("stored", prev);
            row.put("recomputed", next);
            row.put("delta", delta);
            samples.add(row);
            if (!dryRun && prev != next) {
                f.setRiskScore(next);
                findingRepository.save(f);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", samples.size());
        out.put("raised", raised);
        out.put("lowered", lowered);
        out.put("weights", w.toMap());
        out.put("samples", samples);
        out.put("cue", dryRun
                ? "Rescore dry-run — set dryRun=false to persist recomputed riskScore"
                : "Rescore applied to sample findings");
        return out;
    }

    private RiskWeightPolicyEntity resolveOptional(UUID tenantId) {
        if (tenantId != null) {
            var t = repository.findFirstByTenantIdOrderByUpdatedAtDesc(tenantId);
            if (t.isPresent()) return t.get();
        }
        return repository.findFirstByTenantIdIsNullOrderByUpdatedAtDesc().orElse(null);
    }

    private static RiskWeights fromEntity(RiskWeightPolicyEntity e) {
        return new RiskWeights(
                e.getExposurePublic(), e.getExposureInternal(), e.getExposureUnknown(),
                e.getKevBoost(), e.getEpssMaxBoost(), e.getReachable(),
                e.getAgentGapCategory(), e.getAgentGapTag(),
                e.getCriticalityBase(), e.getCriticalityStep());
    }

    private static void apply(RiskWeightPolicyEntity e, RiskWeights w) {
        e.setExposurePublic(w.exposurePublic());
        e.setExposureInternal(w.exposureInternal());
        e.setExposureUnknown(w.exposureUnknown());
        e.setKevBoost(w.kevBoost());
        e.setEpssMaxBoost(w.epssMaxBoost());
        e.setReachable(w.reachable());
        e.setAgentGapCategory(w.agentGapCategory());
        e.setAgentGapTag(w.agentGapTag());
        e.setCriticalityBase(w.criticalityBase());
        e.setCriticalityStep(w.criticalityStep());
    }

    private static FindingDraft sampleDraft(Map<String, Object> body) {
        FindingDraft d = new FindingDraft();
        d.setSeverity(Severity.HIGH);
        d.setExposure(Exposure.PUBLIC);
        d.setKev(true);
        if (body == null) return d;
        if (body.get("severity") != null) {
            try {
                d.setSeverity(Severity.valueOf(String.valueOf(body.get("severity")).toUpperCase(Locale.ROOT)));
            } catch (Exception ignored) {
            }
        }
        if (body.get("exposure") != null) {
            try {
                d.setExposure(Exposure.valueOf(String.valueOf(body.get("exposure")).toUpperCase(Locale.ROOT)));
            } catch (Exception ignored) {
            }
        }
        if (body.get("kev") != null) d.setKev(Boolean.parseBoolean(String.valueOf(body.get("kev"))));
        if (body.get("epss") != null) {
            try {
                d.setEpss(Double.parseDouble(String.valueOf(body.get("epss"))));
            } catch (Exception ignored) {
            }
        }
        if (body.get("reachable") != null && Boolean.parseBoolean(String.valueOf(body.get("reachable")))) {
            d.setComplianceTags("REACHABLE");
            d.setSubCategory("REACHABLE");
        }
        if (body.get("agentGap") != null && Boolean.parseBoolean(String.valueOf(body.get("agentGap")))) {
            d.setCategory(FindingCategory.AGENT_GAP);
            d.setSubCategory("AGENT_MISSING");
        }
        return d;
    }

    private static int criticality(Map<String, Object> body) {
        if (body == null || body.get("criticality") == null) return 3;
        try {
            return Integer.parseInt(String.valueOf(body.get("criticality")));
        } catch (Exception e) {
            return 3;
        }
    }

    private static Map<String, Object> describe(FindingDraft d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("severity", d.getSeverity() == null ? null : d.getSeverity().name());
        m.put("exposure", d.getExposure() == null ? null : d.getExposure().name());
        m.put("kev", d.isKev());
        m.put("epss", d.getEpss());
        m.put("category", d.getCategory() == null ? null : d.getCategory().name());
        m.put("subCategory", d.getSubCategory());
        m.put("complianceTags", d.getComplianceTags());
        return m;
    }

    private static FindingDraft toDraft(FindingEntity f) {
        FindingDraft d = new FindingDraft();
        d.setSeverity(f.getSeverity());
        d.setExposure(f.getExposure());
        d.setKev(f.isKev());
        d.setEpss(f.getEpss());
        d.setCategory(f.getCategory());
        d.setSubCategory(f.getSubCategory());
        d.setComplianceTags(f.getComplianceTags());
        return d;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object o) {
        return (Map<String, Object>) o;
    }
}
