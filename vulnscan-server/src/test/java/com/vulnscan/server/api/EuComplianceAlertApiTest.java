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
        "spring.datasource.url=jdbc:h2:mem:eu142;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceAlertApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void evaluateDigestAckFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.readiness.grade").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/alerts/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.wave").value(142))
                .andExpect(jsonPath("$.euAlerts.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/alerts/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeedSnapshots\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.evaluated").value(true))
                .andExpect(jsonPath("$.euAlerts.alertsCreated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euAlerts.items", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/compliance/eu/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.total").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euAlerts.open").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/alerts")
                        .header("X-API-Key", "test-key")
                        .param("status", "OPEN"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euAlerts.items[0].alertType").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/alerts/digest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.dryRun").value(true))
                .andExpect(jsonPath("$.euAlerts.openCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euAlerts.digest.subject").value(notNullValue()));

        MvcResult list = mvc.perform(get("/api/v1/compliance/eu/alerts")
                        .header("X-API-Key", "test-key")
                        .param("status", "OPEN")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode first = mapper.readTree(list.getResponse().getContentAsString())
                .path("euAlerts").path("items").path(0);
        String alertId = first.path("id").asText();

        mvc.perform(post("/api/v1/compliance/eu/alerts/" + alertId + "/ack")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"note\":\"reviewed in test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.status").value("ACKED"));

        mvc.perform(post("/api/v1/compliance/eu/alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.seeded").value(greaterThanOrEqualTo(1)));
    }
}
