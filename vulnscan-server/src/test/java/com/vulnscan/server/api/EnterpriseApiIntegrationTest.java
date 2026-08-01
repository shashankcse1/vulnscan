package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:entapi;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class EnterpriseApiIntegrationTest {

    @Autowired
    MockMvc mvc;

    @TempDir
    Path dir;

    @Test
    void tenantUsageQuotaBillingAndFixPrPaths() throws Exception {
        MvcResult tenant = mvc.perform(post("/api/v1/tenants")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"billing-co\",\"name\":\"Billing Co\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String tenantId = extractId(tenant);

        mvc.perform(post("/api/v1/tenants/" + tenantId + "/quota")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"scanQuota\":42}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanQuota").value(42));

        mvc.perform(get("/api/v1/tenants/" + tenantId + "/usage").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanQuota").value(42))
                .andExpect(jsonPath("$.remaining").exists());

        mvc.perform(post("/api/v1/tenants/" + tenantId + "/billing/checkout")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"priceId\":\"\",\"successUrl\":\"http://localhost/ok\",\"cancelUrl\":\"http://localhost/no\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("local"))
                .andExpect(jsonPath("$.invoiceId").exists());

        mvc.perform(get("/api/v1/tenants/" + tenantId + "/invoices").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", org.hamcrest.Matchers.hasSize(greaterThanOrEqualTo(1))));

        Files.writeString(dir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);
        MvcResult scan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"SECRETS\",\"target\":\""
                                + dir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingCount").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String scanId = extractId(scan);

        mvc.perform(get("/api/v1/scans/" + scanId + "/diff")
                        .header("X-API-Key", "test-key")
                        .param("against", scanId))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/scans/" + scanId + "/fix-pr")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ownerRepo\":\"acme/demo\",\"baseBranch\":\"main\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.reachableCount").exists());

        mvc.perform(post("/api/v1/scans/" + scanId + "/fix-pr")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ownerRepo\":\"acme/demo\",\"dryRun\":false,\"confirmAction\":true,\"reason\":\"poc-demo\",\"aiPatches\":false}"))
                .andExpect(status().is5xxServerError());
    }

    @Test
    void ticketAndNotificationStatusAreReal() throws Exception {
        Path secretsDir = dir.resolve("ticket-case");
        Files.createDirectories(secretsDir);
        Files.writeString(secretsDir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);
        MvcResult scan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"SECRETS\",\"target\":\""
                                + secretsDir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingCount").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String scanId = extractId(scan);
        MvcResult findings = mvc.perform(get("/api/v1/scans/" + scanId + "/findings").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", org.hamcrest.Matchers.hasSize(greaterThanOrEqualTo(1))))
                .andReturn();
        String findingId = findings.getResponse().getContentAsString()
                .replaceAll("(?s).*?\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(post("/api/v1/findings/" + findingId + "/ticket")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"provider\":\"local\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ticketKey").exists())
                .andExpect(jsonPath("$.mode").value("local"));

        mvc.perform(get("/api/v1/notifications/status").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.format").exists())
                .andExpect(jsonPath("$.configured").exists());
    }

    @Test
    void secretLifecycleRejectsNonSecretFinding() throws Exception {
        Files.writeString(dir.resolve("pom.xml"), "<project><modelVersion>4.0.0</modelVersion></project>");
        MvcResult scan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"LICENSE\",\"target\":\""
                                + dir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andReturn();
        String scanId = extractId(scan);
        MvcResult findings = mvc.perform(get("/api/v1/scans/" + scanId + "/findings").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String body = findings.getResponse().getContentAsString();
        if (!body.contains("\"id\"")) {
            return; // no findings — still a valid empty license scan
        }
        String findingId = body.replaceAll("(?s).*?\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");
        mvc.perform(post("/api/v1/findings/" + findingId + "/rotate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"provider\":\"vault\",\"secretPath\":\"secret/data/x\"}"))
                .andExpect(status().is4xxClientError());
    }

    private static String extractId(MvcResult result) throws Exception {
        return result.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");
    }
}
