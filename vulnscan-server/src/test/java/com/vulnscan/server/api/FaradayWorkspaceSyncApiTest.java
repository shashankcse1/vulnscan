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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:faraday83;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class FaradayWorkspaceSyncApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindExportImportAndSummary() throws Exception {
        mvc.perform(post("/api/v1/integrations/faraday/workspaces/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"syncHosts\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("workspaces-forceSeed"));

        mvc.perform(get("/api/v1/integrations/faraday/workspaces")
                        .header("X-API-Key", "test-key")
                        .param("q", "acme"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/faraday/hosts")
                        .header("X-API-Key", "test-key")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)));

        MvcResult listed = mvc.perform(get("/api/v1/integrations/faraday/workspaces")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String id = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();
        String id2 = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(1).path("id").asText();

        mvc.perform(post("/api/v1/integrations/faraday/workspaces/" + id + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").value(notNullValue()));

        if (id2 != null && !id2.isBlank()) {
            mvc.perform(post("/api/v1/integrations/faraday/workspaces/" + id2 + "/bind")
                            .header("X-API-Key", "test-key")
                            .contentType("application/json")
                            .content("{\"autoCreate\":true}"))
                    .andExpect(status().isOk());
        }

        mvc.perform(post("/api/v1/integrations/faraday/export-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wouldExport").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/faraday/export-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.exported").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/faraday/import-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.imported").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/faraday/workspaces/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.workspaces").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.hosts").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.exported").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.imported").value(greaterThanOrEqualTo(1)));
    }
}
