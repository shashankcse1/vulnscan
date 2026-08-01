package com.vulnscan.engine.orchestrator;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * Industry-standard composite risk: severity × exposure × exploitability × agent-gap × criticality
 * × reachability. Aligns with CNAPP practice without requiring a SaaS graph.
 * Wave 53 — multipliers from {@link RiskWeights} (tenant-configurable via {@link RiskWeightService}).
 */
@Component
public class RiskScorer {

    private final RiskWeightService weightService;

    @Autowired
    public RiskScorer(@Lazy RiskWeightService weightService) {
        this.weightService = weightService;
    }

    public int score(FindingDraft draft) {
        return score(draft, 3);
    }

    /**
     * @param assetCriticality 1 (low) .. 5 (business-critical); default 3
     */
    public int score(FindingDraft draft, int assetCriticality) {
        return score(draft, assetCriticality, effectiveWeights());
    }

    public int score(FindingDraft draft, int assetCriticality, RiskWeights weights) {
        RiskWeights w = weights == null ? RiskWeights.defaults() : weights;
        double base = draft.getSeverity() == null ? Severity.MEDIUM.getWeight() : draft.getSeverity().getWeight();
        double exposureMultiplier = switch (draft.getExposure() == null ? Exposure.UNKNOWN : draft.getExposure()) {
            case PUBLIC -> w.exposurePublic();
            case INTERNAL -> w.exposureInternal();
            case UNKNOWN -> w.exposureUnknown();
        };
        double exploitability = exploitability(draft, w);
        double agentGap = agentGapMultiplier(draft, w);
        double criticality = criticalityMultiplier(draft, assetCriticality, w);
        double reachability = reachabilityMultiplier(draft, w);
        int score = (int) Math.round(base * exposureMultiplier * exploitability * agentGap * criticality * reachability);
        return Math.min(100, Math.max(1, score));
    }

    public RiskWeights effectiveWeights() {
        if (weightService == null) return RiskWeights.defaults();
        return weightService.effective(null);
    }

    private double exploitability(FindingDraft draft, RiskWeights w) {
        if (draft.isKev()) return w.kevBoost();
        Double epss = draft.getEpss();
        if (epss == null) return 1.0;
        return 1.0 + Math.min(w.epssMaxBoost(), Math.max(0.0, epss));
    }

    private double reachabilityMultiplier(FindingDraft draft, RiskWeights w) {
        String sub = draft.getSubCategory() == null ? "" : draft.getSubCategory().toUpperCase(Locale.ROOT);
        String tags = draft.getComplianceTags() == null ? "" : draft.getComplianceTags().toUpperCase(Locale.ROOT);
        if (sub.contains("REACHABLE") || tags.contains("REACHABLE")) return w.reachable();
        return 1.0;
    }

    private double agentGapMultiplier(FindingDraft draft, RiskWeights w) {
        if (draft.getCategory() == FindingCategory.AGENT_GAP) return w.agentGapCategory();
        String sub = draft.getSubCategory() == null ? "" : draft.getSubCategory().toUpperCase(Locale.ROOT);
        if (sub.contains("AGENT_MISSING") || sub.contains("EDR_MISSING")) return w.agentGapCategory();
        String tags = draft.getComplianceTags() == null ? "" : draft.getComplianceTags().toUpperCase(Locale.ROOT);
        if (tags.contains("AGENT_MISSING") || tags.contains("NO_EDR")) return w.agentGapTag();
        return 1.0;
    }

    private double criticalityMultiplier(FindingDraft draft, int assetCriticality, RiskWeights w) {
        int c = Math.min(5, Math.max(1, assetCriticality));
        String tags = draft.getComplianceTags() == null ? "" : draft.getComplianceTags().toUpperCase(Locale.ROOT);
        if (tags.contains("BUSINESS_CRITICAL") || tags.contains("CRITICALITY_5")) c = 5;
        else if (tags.contains("CRITICALITY_4")) c = Math.max(c, 4);
        return w.criticalityBase() + (c * w.criticalityStep());
    }
}
