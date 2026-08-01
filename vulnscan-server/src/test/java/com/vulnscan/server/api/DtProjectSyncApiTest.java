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
        "spring.datasource.url=jdbc:h2:mem:dt80;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class DtProjectSyncApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindPullMappedAndSummary() throws Exception {
        mvc.perform(post("/api/v1/integrations/dependency-track/projects/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        mvc.perform(get("/api/v1/integrations/dependency-track/projects")
                        .header("X-API-Key", "test-key")
                        .param("q", "acme"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/integrations/dependency-track/projects")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String id = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/integrations/dependency-track/projects/" + id + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").value(notNullValue()));

        // bind a second project for pull-mapped coverage
        String id2 = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(1).path("id").asText();
        if (id2 != null && !id2.isBlank()) {
            mvc.perform(post("/api/v1/integrations/dependency-track/projects/" + id2 + "/bind")
                            .header("X-API-Key", "test-key")
                            .contentType("application/json")
                            .content("{\"autoCreate\":true}"))
                    .andExpect(status().isOk());
        }

        mvc.perform(post("/api/v1/integrations/dependency-track/projects/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wouldPull").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/dependency-track/projects/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pulled").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/dependency-track/projects/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projects").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.pulled").value(greaterThanOrEqualTo(1)));
    }
}
