package com.vulnscan.engine.external;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class KubeBenchRunnerTest {

    @Test
    void parsesFailResults() {
        KubeBenchRunner runner = new KubeBenchRunner(mock(ProcessRunner.class),
                new VulnScanProperties(), mock(KubescapeCatalogSyncService.class));
        String json = """
                {"Controls":[{"tests":[{"results":[
                  {"test_number":"1.2.1","test_desc":"Anonymous auth","status":"FAIL",
                   "remediation":"Disable anonymous auth"},
                  {"test_number":"1.2.2","test_desc":"OK control","status":"PASS"}
                ]}]}]}
                """;
        List<FindingDraft> findings = runner.parseJson(json);
        assertFalse(findings.isEmpty());
        assertTrue(findings.get(0).getTitle().contains("1.2.1"));
        assertTrue(findings.stream().noneMatch(f -> f.getTitle().contains("1.2.2")));
    }
}
