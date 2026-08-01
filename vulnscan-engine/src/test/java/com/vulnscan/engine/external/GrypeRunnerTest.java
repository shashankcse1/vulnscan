package com.vulnscan.engine.external;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.Mockito.mock;

class GrypeRunnerTest {

    @Test
    void parsesMatches() {
        GrypeRunner runner = new GrypeRunner(mock(ProcessRunner.class), new VulnScanProperties());
        String json = """
                {"matches":[{"vulnerability":{"id":"CVE-2021-44228","severity":"Critical",
                  "description":"Log4Shell"},"artifact":{"name":"log4j-core","version":"2.14.1"}}]}
                """;
        List<FindingDraft> findings = runner.parseJson(json);
        assertFalse(findings.isEmpty());
        assertEquals("CVE-2021-44228", findings.get(0).getCveId());
    }
}
