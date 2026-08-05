package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ghas104;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class GithubSecurityOverviewApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncRollupsBindSummaryAndExport() throws Exception {
        mvc.perform(post("/api/v1/remediation/security-alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"acme/demo\",\"limit\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/code-scanning/alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"acme/demo\",\"limit\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/secret-scanning/alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"acme/demo\",\"limit\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/github/security-overview/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.mode").value("dashboard-forceSeed"));

        mvc.perform(get("/api/v1/ci/github/security-overview/repos")
                        .header("X-API-Key", "test-key")
                        .param("q", "acme"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult repos = mvc.perform(get("/api/v1/ci/github/security-overview/repos")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String repoId = mapper.readTree(repos.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/ci/github/security-overview/repos/" + repoId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").isNotEmpty());

        mvc.perform(get("/api/v1/ci/github/security-overview/rollups")
                        .header("X-API-Key", "test-key")
                        .param("dimension", "alertType"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items").isArray());

        mvc.perform(get("/api/v1/ci/github/security-overview/rollups")
                        .header("X-API-Key", "test-key")
                        .param("dimension", "severity"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/ci/github/security-overview/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.repos").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.openTotal").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/ci/github/security-overview/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.format").value("csv"))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/ci/github/security-overview/runs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));
    }
}
