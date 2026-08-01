package com.vulnscan.engine.external;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class ProwlerRunnerTest {

    @Test
    void parseJsonMapsFailChecksOnly() {
        ProwlerRunner runner = new ProwlerRunner(mock(ProcessRunner.class), new VulnScanProperties());
        String json = """
                [
                  {"CheckID":"s3_public","CheckTitle":"S3 public","Status":"FAIL","Severity":"critical","ResourceId":"b1","Region":"us-east-1"},
                  {"CheckID":"iam_ok","CheckTitle":"ok","Status":"PASS","Severity":"high","ResourceId":"r"}
                ]
                """;
        List<FindingDraft> findings = runner.parseJson(json);
        assertEquals(1, findings.size());
        assertTrue(findings.get(0).getTitle().contains("s3_public"));
        assertEquals("CSPM_PROWLER", findings.get(0).getSubCategory());
    }
}
