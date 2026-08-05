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
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sonar94;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SonarQgRefStatusApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void seedBindSyncEvaluateExportAndSummary() throws Exception {
        mvc.perform(post("/api/v1/integrations/sonar/quality-gates/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)));

        MvcResult gates = mvc.perform(get("/api/v1/integrations/sonar/quality-gates")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String gateId = mapper.readTree(gates.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/integrations/sonar/quality-gates/" + gateId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true,\"sonarProjectKey\":\"wave94-lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true));

        mvc.perform(post("/api/v1/integrations/sonar/quality-gates/" + gateId + "/refs/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"refType\":\"BRANCH\",\"refName\":\"main\",\"sonarProjectKey\":\"wave94-lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refType").value("BRANCH"))
                .andExpect(jsonPath("$.refName").value("main"));

        mvc.perform(post("/api/v1/integrations/sonar/quality-gates/" + gateId + "/refs/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"refType\":\"PULL_REQUEST\",\"refName\":\"42\",\"sonarProjectKey\":\"wave94-lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refType").value("PULL_REQUEST"));

        mvc.perform(post("/api/v1/integrations/sonar/quality-gates/refs/status/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.synced").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.mode").value("refs-forceSeed"));

        mvc.perform(get("/api/v1/integrations/sonar/quality-gates/refs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.items[*].refType", hasItem("BRANCH")))
                .andExpect(jsonPath("$.items[*].refType", hasItem("PULL_REQUEST")));

        mvc.perform(post("/api/v1/integrations/sonar/quality-gates/" + gateId + "/refs/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "refType":"PULL_REQUEST",
                                  "refName":"99",
                                  "sonarProjectKey":"wave94-lab",
                                  "findings":[{"title":"Lab CRITICAL","severity":"CRITICAL","category":"SAST"}]
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.status").value("ERROR"))
                .andExpect(jsonPath("$.observationId").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/sonar/quality-gates/refs/observations")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)));

        mvc.perform(get("/api/v1/integrations/sonar/quality-gates/refs/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csv").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/sonar/quality-gates/refs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bindings").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.branch").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.pullRequest").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.observations").value(greaterThanOrEqualTo(2)));
    }
}
