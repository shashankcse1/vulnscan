package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:opa90;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class OpaControlPlaneApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindEvaluateAndDecisions() throws Exception {
        mvc.perform(post("/api/v1/policies/opa/packs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.dryRun").value(false));

        MvcResult packs = mvc.perform(get("/api/v1/policies/opa/packs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.items[*].name", hasItem("release")))
                .andReturn();
        String releaseId = null;
        for (var n : mapper.readTree(packs.getResponse().getContentAsString()).path("items")) {
            if ("release".equals(n.path("name").asText())) {
                releaseId = n.path("id").asText();
                break;
            }
        }
        if (releaseId == null) throw new AssertionError("release pack missing after sync");

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave90-opa-app");
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        mvc.perform(post("/api/v1/policies/opa/packs/" + releaseId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"applicationId\":\"" + app.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").value(app.getId().toString()));

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/opa-pack")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pack.name").value("release"));

        mvc.perform(put("/api/v1/applications/" + app.getId() + "/opa-pack")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"strict\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("strict"));

        mvc.perform(post("/api/v1/policies/opa/packs/" + releaseId + "/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "applicationId": "%s",
                                  "findings": [
                                    {"title":"Lab CRITICAL","severity":"CRITICAL","category":"SAST"}
                                  ]
                                }
                                """.formatted(app.getId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.decisionId").isNotEmpty())
                .andExpect(jsonPath("$.packName").value("release"));

        mvc.perform(get("/api/v1/policies/opa/decisions")
                        .header("X-API-Key", "test-key")
                        .param("applicationId", app.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items[0].passed").value(false));

        mvc.perform(get("/api/v1/policies/opa/packs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.packs").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.decisions").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.failed").value(greaterThanOrEqualTo(1)));
    }
}
