package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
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
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cra147;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraSupportPeriodWatchApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncEvaluateAckDigestFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/support-watches/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.seeded").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/cra/support-watches/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.watchesCreated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatch.items", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/compliance/cra/support-watches/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.total").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatch.open").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/cra/support-watches")
                        .header("X-API-Key", "test-key")
                        .param("status", "OPEN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatch.items[0].severity").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/support-watches/digest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.dryRun").value(true))
                .andExpect(jsonPath("$.supportWatch.openCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatch.digest.subject").value(notNullValue()));

        MvcResult list = mvc.perform(get("/api/v1/compliance/cra/support-watches")
                        .header("X-API-Key", "test-key")
                        .param("status", "OPEN")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode first = mapper.readTree(list.getResponse().getContentAsString())
                .path("supportWatch").path("items").path(0);
        String watchId = first.path("id").asText();

        mvc.perform(post("/api/v1/compliance/cra/support-watches/" + watchId + "/ack")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"note\":\"reviewed in test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.watchStatus").value("ACKED"));

        mvc.perform(get("/api/v1/compliance/cra/support-watches/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.wave").value(147))
                .andExpect(jsonPath("$.supportWatch.cue").value(notNullValue()));
    }
}
