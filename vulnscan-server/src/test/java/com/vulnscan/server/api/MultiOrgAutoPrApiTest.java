package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasKey;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:multiorg78;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class MultiOrgAutoPrApiTest {

    @Autowired MockMvc mvc;

    @Test
    void orgsSyncPreviewByOrgAndAlertsByOrg() throws Exception {
        mvc.perform(put("/api/v1/remediation/auto-prs/orgs")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {"orgs":[
                                  {"orgLogin":"acme","enabled":true},
                                  {"orgLogin":"widgets","enabled":true}
                                ]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(2))
                .andExpect(jsonPath("$.orgs[0].orgLogin").value("acme"));

        mvc.perform(get("/api/v1/remediation/auto-prs/orgs").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(2));

        mvc.perform(post("/api/v1/remediation/auto-prs/orgs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "orgs":["acme","widgets"],
                                  "forceSeed":true,
                                  "dryRun":false,
                                  "confirmAction":true,
                                  "mergeRepos":true
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.synced").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.reposMerged").value(greaterThanOrEqualTo(2)));

        mvc.perform(get("/api/v1/remediation/auto-prs/repos").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)));

        mvc.perform(post("/api/v1/remediation/auto-prs/preview-by-org")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.orgCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.byOrg").isArray());

        mvc.perform(post("/api/v1/remediation/security-alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {"orgs":["acme"],"forceSeed":true,"dryRun":false,"limit":6}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/remediation/security-alerts")
                        .header("X-API-Key", "test-key")
                        .param("org", "acme")
                        .param("limit", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.byOrg", hasKey("acme")));

        mvc.perform(get("/api/v1/remediation/security-alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.byOrg").exists());

        mvc.perform(post("/api/v1/remediation/auto-prs/orgs")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"orgLogin\":\"labs\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.added").value("labs"));

        mvc.perform(delete("/api/v1/remediation/auto-prs/orgs")
                        .header("X-API-Key", "test-key")
                        .param("orgLogin", "labs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.removed").value(true));
    }
}
