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
        "spring.datasource.url=jdbc:h2:mem:eu171;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuSlaBoardAlertApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void evaluateSummaryReadinessAckDigestFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/sla-board/alerts/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.wave").value(171))
                .andExpect(jsonPath("$.euSlaAlerts.evaluated").value(true))
                .andExpect(jsonPath("$.euSlaAlerts.alertsCreated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaAlerts.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.total").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaAlerts.open").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaAlerts.wave").value(171));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.canEvaluate").value(true))
                .andExpect(jsonPath("$.euSlaAlerts.wave").value(171))
                .andExpect(jsonPath("$.euSlaAlerts.cue").value(notNullValue()));

        MvcResult listResult = mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts")
                        .header("X-API-Key", "test-key")
                        .param("status", "OPEN")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaAlerts.items[0].alertType").value(notNullValue()))
                .andReturn();

        JsonNode items = mapper.readTree(listResult.getResponse().getContentAsString())
                .path("euSlaAlerts").path("items");
        String alertId = items.get(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/eu/sla-board/alerts/" + alertId + "/ack")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"note\":\"reviewed in api test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.status").value("ACKED"))
                .andExpect(jsonPath("$.euSlaAlerts.ackedAt").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/sla-board/alerts/digest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.dryRun").value(true))
                .andExpect(jsonPath("$.euSlaAlerts.digest.kind").value("eu-sla-board-alerts"))
                .andExpect(jsonPath("$.euSlaAlerts.wave").value(171));
    }
}
