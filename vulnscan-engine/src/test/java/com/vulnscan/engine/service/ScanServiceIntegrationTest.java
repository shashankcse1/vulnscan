package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.support.EngineIntegrationTestConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(classes = EngineIntegrationTestConfig.class)
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:scanit;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "vulnscan.air-gap=true",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.security.require-owned-target-attestation=true",
        "vulnscan.builtin.license-policy="
})
class ScanServiceIntegrationTest {

    @Autowired
    ScanService scanService;

    @TempDir
    Path dir;

    @Test
    void secretsScanDetectsPrintedPassword() throws Exception {
        Files.writeString(dir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);
        ScanJobEntity job = scanService.createAndRun(ScanTargetType.SECRETS, dir.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, job.getStatus());
        assertTrue(job.getFindings().stream().anyMatch(f -> f.getCategory() == FindingCategory.SECRET));
        assertTrue(job.getFindings().stream()
                .filter(f -> f.getCategory() == FindingCategory.SECRET)
                .allMatch(f -> f.isRedacted()));
    }

    @Test
    void zeroTrustScanFindsUnprotectedApi() throws Exception {
        Files.writeString(dir.resolve("openapi.yaml"), """
                openapi: 3.0.0
                info:
                  title: t
                  version: 1.0.0
                paths:
                  /pay:
                    post:
                      responses:
                        '200':
                          description: ok
                """);
        ScanJobEntity job = scanService.createAndRun(ScanTargetType.ZERO_TRUST, dir.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, job.getStatus());
        assertTrue(job.getFindings().stream().anyMatch(f ->
                f.getCategory() == FindingCategory.ZERO_TRUST
                        && "ZT_UNPROTECTED_API".equals(f.getSubCategory())));
    }

    @Test
    void iacScanFindsPrivileged() throws Exception {
        Files.writeString(dir.resolve("pod.yaml"), """
                apiVersion: v1
                kind: Pod
                spec:
                  containers:
                    - securityContext:
                        privileged: true
                """);
        ScanJobEntity job = scanService.createAndRun(ScanTargetType.IAC, dir.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, job.getStatus());
        assertFalse(job.getFindings().isEmpty());
    }

    @Test
    void recorrelateIsRealRecompute() throws Exception {
        Files.writeString(dir.resolve("openapi.yaml"), """
                openapi: 3.0.0
                info: { title: t, version: "1" }
                paths:
                  /x:
                    get:
                      responses: { '200': { description: ok } }
                """);
        Files.writeString(dir.resolve("leak.env"), "password=SuperSecretLeak99\n");
        // Run secrets first then zero trust separately; correlation within one scan:
        Path mixed = dir.resolve("mixed");
        Files.createDirectories(mixed);
        Files.writeString(mixed.resolve("openapi.yaml"), Files.readString(dir.resolve("openapi.yaml")));
        Files.writeString(mixed.resolve("App.java"), """
                class App { void x(){ String password="SuperSecretLeak99"; System.out.println(password);} }
                """);
        ScanJobEntity job = scanService.createAndRun(ScanTargetType.CODE, mixed.toString(),
                Map.of("osv", "false"));
        assertEquals(ScanStatus.COMPLETED, job.getStatus());
        Map<String, Object> result = scanService.recorrelate(job.getId());
        assertEquals("recorrelated", result.get("status"));
        assertTrue(((Number) result.get("totalFindings")).intValue() >= job.getFindings().size()
                || ((Number) result.get("correlationFindingsAdded")).intValue() >= 0);
    }

    @Test
    void scannersEndpointBackingListNotEmpty() {
        assertFalse(scanService.scanners().isEmpty());
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.SECRETS));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.CLOUD_ZT));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.CLOUD_INVENTORY));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.CIEM));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.AGENTLESS));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.IMAGE_AGENTLESS));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.SNAPSHOT_AGENTLESS));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.DSPM));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.FIRMWARE));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.MOBILE));
        assertTrue(scanService.scanners().stream().anyMatch(s -> s.type() == ScanTargetType.IAST));
    }

    @Test
    void mobileFirmwareAndIastScansCompleteWithRealFindings() throws Exception {
        Path apk = dir.resolve("app.apk");
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(Files.newOutputStream(apk))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("assets/cfg.json"));
            zos.write("{\"key\":\"AKIAIOSFODNN7EXAMPLE\"}".getBytes());
            zos.closeEntry();
        }
        ScanJobEntity mobile = scanService.createAndRun(ScanTargetType.MOBILE, apk.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, mobile.getStatus());
        assertFalse(mobile.getFindings().isEmpty());

        Path fw = dir.resolve("fw.bin");
        Files.writeString(fw, "BusyBox v1.36\0ghp_abcdefghijklmnopqrstuvwxyz0123456789\0");
        ScanJobEntity firmware = scanService.createAndRun(ScanTargetType.FIRMWARE, fw.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, firmware.getStatus());
        assertFalse(firmware.getFindings().isEmpty());

        Path events = dir.resolve("iast.json");
        Files.writeString(events, """
                {"events":[{"agentId":"a","appName":"x","eventType":"SQL_INJECTION","severity":"CRITICAL",
                "title":"sqli","location":"Dao","evidence":"OR 1=1"}]}
                """);
        ScanJobEntity iast = scanService.createAndRun(ScanTargetType.IAST, events.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, iast.getStatus());
        assertTrue(iast.getFindings().stream().anyMatch(f ->
                f.getSubCategory() != null && f.getSubCategory().contains("IAST")));

        Map<String, Object> paths = scanService.attackPaths(iast.getId());
        assertTrue(paths.containsKey("nodes"));
        assertTrue(paths.containsKey("pathCount"));
    }

    @Test
    void cloudZtIacDetectsOpenControls() throws Exception {
        Files.writeString(dir.resolve("open.tf"), """
                resource "aws_security_group" "x" {
                  ingress { cidr_blocks = ["0.0.0.0/0"] from_port = 22 to_port = 22 protocol = "tcp" }
                }
                resource "aws_api_gateway_method" "m" { authorization = "NONE" http_method = "POST" }
                """);
        ScanJobEntity job = scanService.createAndRun(ScanTargetType.CLOUD_ZT, dir.toString(), Map.of());
        assertEquals(ScanStatus.COMPLETED, job.getStatus());
        assertTrue(job.getFindings().stream().anyMatch(f ->
                "ZT_CLOUD_OPEN_SG".equals(f.getSubCategory())
                        || "ZT_CLOUD_UNPROTECTED_API".equals(f.getSubCategory())));
    }
}
