package com.vulnscan.engine.external;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CheckovRunnerTest {

    @Test
    void parsesFailedChecksFromSampleJson() {
        VulnScanProperties props = new VulnScanProperties();
        ProcessRunner pr = mock(ProcessRunner.class);
        when(pr.commandExists("checkov")).thenReturn(false);
        CheckovRunner runner = new CheckovRunner(pr, props, null, null, null);
        String json = """
                {"results":{"failed_checks":[
                  {"check_id":"CKV_AWS_20","check_name":"S3 public","file_path":"a.tf",
                   "resource":"aws_s3_bucket.b","severity":"HIGH"}
                ]}}
                """;
        List<FindingDraft> findings = runner.parseJson(json);
        assertFalse(findings.isEmpty());
        assertTrue(findings.get(0).getTitle().contains("CKV_AWS_20"));
        assertTrue("checkov".equals(findings.get(0).getRawTool()));
    }
}
