package com.vulnscan.engine.policy;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class QualityGateEvaluatorTest {

    private final QualityGateEvaluator gate = new QualityGateEvaluator();

    @Test
    void defaultGateFailsOnSecret() {
        FindingEntity secret = finding(Severity.HIGH, FindingCategory.SECRET, "leaked");
        assertFalse(gate.defaultReleaseGate(List.of(secret)).passed());
    }

    @Test
    void defaultGateFailsOnCritical() {
        FindingEntity crit = finding(Severity.CRITICAL, FindingCategory.SCA, "cve");
        assertFalse(gate.defaultReleaseGate(List.of(crit)).passed());
    }

    @Test
    void defaultGatePassesInfoOnly() {
        FindingEntity info = finding(Severity.INFO, FindingCategory.INFO, "note");
        assertTrue(gate.defaultReleaseGate(List.of(info)).passed());
    }

    @Test
    void blockUnsignedImagesFailsProvenanceUnsigned() {
        FindingEntity unsigned = finding(Severity.HIGH, FindingCategory.PROVENANCE, "Image unsigned");
        unsigned.setSubCategory("UNSIGNED");
        assertTrue(gate.defaultReleaseGate(List.of(unsigned)).passed());
        assertFalse(gate.defaultReleaseGate(List.of(unsigned), true).passed());
    }

    @Test
    void blockUnsignedImagesIgnoresVerifiedProvenance() {
        FindingEntity ok = finding(Severity.INFO, FindingCategory.PROVENANCE, "Image signature verified");
        ok.setSubCategory("VERIFIED");
        assertTrue(gate.defaultReleaseGate(List.of(ok), true).passed());
    }

    private FindingEntity finding(Severity sev, FindingCategory cat, String title) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setSeverity(sev);
        f.setCategory(cat);
        f.setTitle(title);
        f.setFingerprint(title);
        return f;
    }
}
