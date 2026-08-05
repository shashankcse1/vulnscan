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
        "spring.datasource.url=jdbc:h2:mem:nis2138;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Nis2IncidentNotificationApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncTransitionEvaluateSlaPolicyTimelineReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/nis2/incidents/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.nis2.mode").value("incidents-forceSeed"))
                .andExpect(jsonPath("$.nis2.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/nis2/incidents/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.total").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.nis2.open").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.nis2.wave").value(138))
                .andExpect(jsonPath("$.nis2.cue").value(notNullValue()));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/nis2/incidents")
                        .header("X-API-Key", "test-key")
                        .param("status", "DETECTED")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.count").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String incidentId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("nis2").path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/nis2/incidents/" + incidentId + "/transition")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"toStatus\":\"EARLY_WARNING\",\"note\":\"Lab early warning sent\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.transitioned").value(true))
                .andExpect(jsonPath("$.nis2.toStatus").value("EARLY_WARNING"));

        mvc.perform(post("/api/v1/compliance/nis2/incidents/evaluate-sla")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.evaluated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.nis2.earlyWarningOverdue").value(notNullValue()))
                .andExpect(jsonPath("$.nis2.notificationOverdue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/nis2/policy")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.earlyWarningHours").value(24))
                .andExpect(jsonPath("$.nis2.notificationHours").value(72))
                .andExpect(jsonPath("$.nis2.wave").value(138));

        mvc.perform(get("/api/v1/compliance/nis2/incidents/" + incidentId + "/timeline")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.events").isArray())
                .andExpect(jsonPath("$.nis2.events.length()").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/nis2/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.nis2.openIncidents").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.nis2.cue").value(notNullValue()));
    }
}
