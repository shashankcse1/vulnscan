package com.vulnscan.engine.compliance;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class ComplianceTaggerTest {

    private final ComplianceTagger tagger = new ComplianceTagger();

    @Test
    void stampsSecretFrameworksAndBoardVisible() {
        FindingDraft d = new FindingDraft()
                .setCategory(FindingCategory.SECRET)
                .setSeverity(Severity.CRITICAL);
        tagger.enrich(d);
        assertTrue(d.getComplianceTags().contains("OWASP-A07"));
        assertTrue(d.getComplianceTags().contains("PCI-DSS-3.4"));
        assertTrue(d.getComplianceTags().contains("BOARD-VISIBLE"));
    }

    @Test
    void stampsKevAndPreservesExisting() {
        FindingDraft d = new FindingDraft()
                .setCategory(FindingCategory.CVE)
                .setSeverity(Severity.HIGH)
                .setComplianceTags("CUSTOM")
                .setKev(true);
        tagger.enrich(d);
        assertTrue(d.getComplianceTags().contains("CUSTOM"));
        assertTrue(d.getComplianceTags().contains("CISA-KEV"));
        assertTrue(d.getComplianceTags().contains("OWASP-A06"));
    }
}
