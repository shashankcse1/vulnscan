package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BuiltinCloudZeroTrustEngineTest {

    @TempDir
    Path dir;

    @Test
    void detectsOpenSgAndUnauthApiGateway() throws Exception {
        Files.writeString(dir.resolve("bad.tf"), """
                resource "aws_security_group" "x" {
                  ingress {
                    cidr_blocks = ["0.0.0.0/0"]
                    from_port = 22
                    to_port = 22
                    protocol = "tcp"
                  }
                }
                resource "aws_api_gateway_method" "m" {
                  authorization = "NONE"
                  http_method = "POST"
                }
                """);
        List<FindingDraft> findings = new BuiltinCloudZeroTrustEngine().analyze(dir);
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.ZERO_TRUST
                        && "ZT_CLOUD_OPEN_SG".equals(f.getSubCategory())));
        assertTrue(findings.stream().anyMatch(f ->
                "ZT_CLOUD_UNPROTECTED_API".equals(f.getSubCategory())));
    }
}
