package com.vulnscan.engine.remediation;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PlaybookServiceTest {

    @Test
    void attachesSecretPlaybook() {
        PlaybookService svc = new PlaybookService(null);
        FindingDraft d = new FindingDraft()
                .setTitle("Hardcoded AWS key")
                .setCategory(FindingCategory.SECRET)
                .setSeverity(Severity.CRITICAL)
                .setRemediation("Rotate key");
        svc.enrich(d);
        assertNotNull(d.getPlaybookId());
        assertTrue(d.getRemediation().contains("Playbook"));
        assertFalse(svc.list().isEmpty());
    }
}
