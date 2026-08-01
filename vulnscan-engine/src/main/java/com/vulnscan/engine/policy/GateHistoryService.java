package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.GateEvaluationEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.GateEvaluationRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 58 — persist Sonar-style quality gate evaluations for app/scan history.
 */
@Service
public class GateHistoryService {

    private final GateEvaluationRepository gateEvaluationRepository;
    private final FindingRepository findingRepository;
    private final QualityGateEvaluator qualityGateEvaluator;
    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final AuditService auditService;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public GateHistoryService(GateEvaluationRepository gateEvaluationRepository,
                              FindingRepository findingRepository,
                              QualityGateEvaluator qualityGateEvaluator,
                              QualityGatePolicyLoader qualityGatePolicyLoader,
                              AuditService auditService) {
        this.gateEvaluationRepository = gateEvaluationRepository;
        this.findingRepository = findingRepository;
        this.qualityGateEvaluator = qualityGateEvaluator;
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> record(UUID scanId, String policy, UUID applicationId,
                                      Boolean blockUnsignedImages, String actor, UUID tenantId) {
        var findings = findingRepository.findByScanJobId(scanId);
        String policyKey = policy == null || policy.isBlank() ? "release" : policy.trim().toLowerCase(Locale.ROOT);
        QualityGatePolicyLoader.LoadedPolicy loaded = qualityGatePolicyLoader.loadByName(policyKey);
        QualityGateEvaluator.GateOptions opts = loaded.options();
        if (blockUnsignedImages != null) {
            opts = new QualityGateEvaluator.GateOptions(
                    opts.failAtOrAbove(), opts.failCategories(), opts.maxCritical(), blockUnsignedImages);
        }
        QualityGateEvaluator.GateResult result = qualityGateEvaluator.evaluate(findings, opts);

        GateEvaluationEntity e = new GateEvaluationEntity();
        e.setId(UUID.randomUUID());
        e.setScanJobId(scanId);
        e.setApplicationId(applicationId);
        e.setTenantId(tenantId);
        e.setPolicy(loaded.name());
        e.setPassed(result.passed());
        e.setFindingCount(findings.size());
        e.setViolationCount(result.violations().size());
        e.setActor(actor);
        e.setCreatedAt(Instant.now());
        try {
            List<String> clipped = result.violations().stream().limit(40).toList();
            e.setViolationsJson(objectMapper.writeValueAsString(clipped));
        } catch (Exception ex) {
            e.setViolationsJson("[]");
        }
        gateEvaluationRepository.save(e);
        auditService.record("GATE_EVALUATION_RECORDED", actor, "GateEvaluation", e.getId().toString(),
                "scan=" + scanId + " policy=" + loaded.name() + " passed=" + result.passed(), tenantId);

        Map<String, Object> out = toView(e);
        out.put("violations", result.violations());
        out.put("policySource", loaded.source());
        out.put("failAtOrAbove", opts.failAtOrAbove().name());
        out.put("blockUnsignedImages", opts.blockUnsignedImages());
        out.put("cue", "Quality gate evaluation recorded — history via /applications/{id}/gate-history");
        return out;
    }

    public List<Map<String, Object>> historyForApplication(UUID applicationId, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        return gateEvaluationRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId).stream()
                .limit(lim)
                .map(this::toView)
                .toList();
    }

    public List<Map<String, Object>> historyForScan(UUID scanId, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        return gateEvaluationRepository.findByScanJobIdOrderByCreatedAtDesc(scanId).stream()
                .limit(lim)
                .map(this::toView)
                .toList();
    }

    public Map<String, Object> summary(UUID applicationId) {
        List<GateEvaluationEntity> rows =
                gateEvaluationRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId);
        long passed = rows.stream().filter(GateEvaluationEntity::isPassed).count();
        long failed = rows.size() - passed;
        int streak = 0;
        for (GateEvaluationEntity row : rows) {
            if (row.isPassed()) streak++;
            else break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("total", rows.size());
        out.put("passed", passed);
        out.put("failed", failed);
        out.put("passRate", rows.isEmpty() ? null : Math.round((passed * 1000.0) / rows.size()) / 10.0);
        out.put("passStreak", streak);
        out.put("latest", rows.isEmpty() ? null : toView(rows.get(0)));
        out.put("cue", "Sonar-style quality gate history summary");
        return out;
    }

    private Map<String, Object> toView(GateEvaluationEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("scanId", e.getScanJobId().toString());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("policy", e.getPolicy());
        m.put("passed", e.isPassed());
        m.put("findingCount", e.getFindingCount());
        m.put("violationCount", e.getViolationCount());
        m.put("actor", e.getActor());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }
}
