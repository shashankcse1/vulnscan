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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu177;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuTrendAlertApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void evaluateSummaryReadinessListAckDigestFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/trends/alerts/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.wave").value(177))
                .andExpect(jsonPath("$.euTrendAlerts.evaluated").value(true))
                .andExpect(jsonPath("$.euTrendAlerts.alertsCreated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrendAlerts.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/trends/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.total").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrendAlerts.open").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrendAlerts.wave").value(177));

        mvc.perform(get("/api/v1/compliance/eu/trends/alerts/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.canEvaluate").value(true))
                .andExpect(jsonPath("$.euTrendAlerts.wave").value(177))
                .andExpect(jsonPath("$.euTrendAlerts.cue").value(notNullValue()));

        MvcResult listResult = mvc.perform(get("/api/v1/compliance/eu/trends/alerts")
                        .header("X-API-Key", "test-key")
                        .param("status", "OPEN")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrendAlerts.items[0].alertType").value(notNullValue()))
                .andReturn();

        JsonNode items = mapper.readTree(listResult.getResponse().getContentAsString())
                .path("euTrendAlerts").path("items");
        String alertId = items.get(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/eu/trends/alerts/" + alertId + "/ack")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"note\":\"reviewed in api test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.status").value("ACKED"))
                .andExpect(jsonPath("$.euTrendAlerts.ackedAt").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/trends/alerts/digest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.dryRun").value(true))
                .andExpect(jsonPath("$.euTrendAlerts.digest.kind").value("eu-trend-alerts"))
                .andExpect(jsonPath("$.euTrendAlerts.wave").value(177));
    }
}
