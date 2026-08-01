package com.vulnscan.engine.orchestrator;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class RiskScorerTest {

    private final RiskScorer scorer = new RiskScorer(null);

    @Test
    void kevAndPublicBoostScore() {
        FindingDraft base = new FindingDraft().setSeverity(Severity.HIGH).setExposure(Exposure.INTERNAL);
        FindingDraft boosted = new FindingDraft().setSeverity(Severity.HIGH).setExposure(Exposure.PUBLIC).setKev(true);
        assertTrue(scorer.score(boosted) > scorer.score(base));
        assertTrue(scorer.score(boosted) <= 100);
        assertTrue(scorer.score(base) >= 1);
    }

    @Test
    void criticalityAndAgentGapIncreaseScore() {
        FindingDraft plain = new FindingDraft().setSeverity(Severity.HIGH).setExposure(Exposure.INTERNAL);
        FindingDraft gap = new FindingDraft().setSeverity(Severity.HIGH).setExposure(Exposure.INTERNAL)
                .setCategory(com.vulnscan.core.domain.FindingCategory.AGENT_GAP)
                .setSubCategory("AGENT_MISSING");
        assertTrue(scorer.score(gap, 5) > scorer.score(plain, 1));
    }

    @Test
    void reachableTagBoostsScore() {
        FindingDraft plain = new FindingDraft().setSeverity(Severity.HIGH).setExposure(Exposure.INTERNAL);
        FindingDraft reachable = new FindingDraft().setSeverity(Severity.HIGH).setExposure(Exposure.INTERNAL)
                .setComplianceTags("REACHABLE")
                .setSubCategory("REACHABLE");
        assertTrue(scorer.score(reachable) > scorer.score(plain));
    }
}
