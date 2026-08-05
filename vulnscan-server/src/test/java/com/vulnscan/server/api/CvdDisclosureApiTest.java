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
        "spring.datasource.url=jdbc:h2:mem:cvd133;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CvdDisclosureApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncSummaryTransitionEvaluateSlaPolicyTimelineReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cvd/cases/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvd.mode").value("cases-forceSeed"))
                .andExpect(jsonPath("$.cvd.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cvd/cases/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.total").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvd.open").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvd.wave").value(133))
                .andExpect(jsonPath("$.cvd.cue").value(notNullValue()));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/cvd/cases")
                        .header("X-API-Key", "test-key")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.count").value(greaterThanOrEqualTo(3)))
                .andReturn();
        String caseId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("cvd").path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/cvd/cases/" + caseId + "/transition")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"toStatus\":\"TRIAGED\",\"note\":\"Initial triage complete\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.transitioned").value(true))
                .andExpect(jsonPath("$.cvd.toStatus").value("TRIAGED"));

        mvc.perform(post("/api/v1/compliance/cvd/cases/evaluate-sla")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.evaluated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvd.triageOverdue").value(notNullValue()))
                .andExpect(jsonPath("$.cvd.fixOverdue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cvd/policy")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.acknowledgeHours").value(24))
                .andExpect(jsonPath("$.cvd.criticalFixHours").value(72))
                .andExpect(jsonPath("$.cvd.wave").value(133));

        mvc.perform(get("/api/v1/compliance/cvd/cases/" + caseId + "/timeline")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.events").isArray())
                .andExpect(jsonPath("$.cvd.events.length()").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/cvd/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvd.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.cvd.openCases").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvd.cue").value(notNullValue()));
    }
}
