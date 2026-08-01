package com.vulnscan.engine.orchestrator;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 43/53 — explain composite risk score factors using active tenant weights.
 */
@Service
public class RiskExplainService {

    private final FindingRepository findingRepository;
    private final RiskScorer riskScorer;
    private final RiskWeightService riskWeightService;

    public RiskExplainService(FindingRepository findingRepository,
                              RiskScorer riskScorer,
                              RiskWeightService riskWeightService) {
        this.findingRepository = findingRepository;
        this.riskScorer = riskScorer;
        this.riskWeightService = riskWeightService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> explain(UUID findingId) {
        FindingEntity f = findingRepository.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
        FindingDraft draft = toDraft(f);
        RiskWeights w = riskWeightService.effective(null);
        int recomputed = riskScorer.score(draft, 3, w);
        List<Map<String, Object>> factors = new ArrayList<>();
        Severity sev = f.getSeverity() == null ? Severity.MEDIUM : f.getSeverity();
        factors.add(factor("severity", sev.name(), sev.getWeight(), "Base severity weight"));
        Exposure exp = f.getExposure() == null ? Exposure.UNKNOWN : f.getExposure();
        double expMul = switch (exp) {
            case PUBLIC -> w.exposurePublic();
            case INTERNAL -> w.exposureInternal();
            case UNKNOWN -> w.exposureUnknown();
        };
        factors.add(factor("exposure", exp.name(), expMul, "PUBLIC raises priority (configurable)"));
        double exploit = 1.0;
        if (f.isKev()) {
            exploit = w.kevBoost();
            factors.add(factor("kev", "true", exploit, "CISA KEV boost (configurable)"));
        } else if (f.getEpss() != null) {
            exploit = 1.0 + Math.min(w.epssMaxBoost(), Math.max(0.0, f.getEpss()));
            factors.add(factor("epss", String.valueOf(f.getEpss()), exploit,
                    "EPSS continuous curve 1.0–(1+epssMaxBoost)"));
        } else {
            factors.add(factor("exploitability", "neutral", 1.0, "No KEV/EPSS signal"));
        }
        String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toUpperCase(Locale.ROOT);
        String tags = f.getComplianceTags() == null ? "" : f.getComplianceTags().toUpperCase(Locale.ROOT);
        double reach = (sub.contains("REACHABLE") || tags.contains("REACHABLE")) ? w.reachable() : 1.0;
        factors.add(factor("reachability", reach > 1 ? "REACHABLE" : "unknown", reach, "Import/usage evidence"));
        double agent = 1.0;
        if (f.getCategory() == FindingCategory.AGENT_GAP
                || sub.contains("AGENT_MISSING") || sub.contains("EDR_MISSING")) {
            agent = w.agentGapCategory();
        } else if (tags.contains("AGENT_MISSING") || tags.contains("NO_EDR")) {
            agent = w.agentGapTag();
        }
        factors.add(factor("agentGap", agent > 1 ? "gap" : "none", agent, "Missing EDR/agent posture"));
        double crit = w.criticalityBase() + (3 * w.criticalityStep());
        factors.add(factor("criticality", "default~3", crit, "Asset criticality 1–5 (configurable base/step)"));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingId", f.getId().toString());
        out.put("title", f.getTitle());
        out.put("storedRiskScore", f.getRiskScore());
        out.put("recomputedRiskScore", recomputed);
        out.put("weights", w.toMap());
        out.put("factors", factors);
        out.put("formula", "clamp(1..100, severity × exposure × exploitability × agentGap × criticality × reachability)");
        out.put("cue", "Risk explain — uses active /risk/weights multipliers");
        return out;
    }

    private static Map<String, Object> factor(String name, String value, double multiplier, String why) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("value", value);
        m.put("multiplier", multiplier);
        m.put("why", why);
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
}
