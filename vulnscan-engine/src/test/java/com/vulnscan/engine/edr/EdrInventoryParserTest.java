package com.vulnscan.engine.edr;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class EdrInventoryParserTest {

    @Test
    void parsesCrowdStrikeAlerts() {
        String json = """
                {"resources":[{"hostname":"web-1","status":"offline","agent_version":""}],
                 "alerts":[{"name":"Credential Dumping","severity":"critical","hostname":"web-1","description":"lsass access"}]}
                """;
        List<FindingDraft> findings = new EdrInventoryParser().parse(json, "crowdstrike");
        assertTrue(findings.stream().anyMatch(f -> "EDR_MISSING".equals(f.getSubCategory())
                || "AGENT_UNHEALTHY".equals(f.getSubCategory())));
        assertTrue(findings.stream().anyMatch(f -> "EDR_ALERT".equals(f.getSubCategory())));
        assertTrue(findings.stream().allMatch(f ->
                f.getCategory() == FindingCategory.AGENT_GAP || f.getCategory() == FindingCategory.INFO));
    }
}
