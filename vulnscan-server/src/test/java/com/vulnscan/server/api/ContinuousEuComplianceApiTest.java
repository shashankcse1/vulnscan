package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu140;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.continuous.eu=true"
})
class ContinuousEuComplianceApiTest {

    @Autowired MockMvc mvc;

    @Test
    void statusRunDryRunLiveRunsListReadinessFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/continuous/status")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euContinuous.armed").value(true))
                .andExpect(jsonPath("$.euContinuous.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/continuous/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euContinuous.ok").value(true))
                .andExpect(jsonPath("$.euContinuous.dryRun").value(true))
                .andExpect(jsonPath("$.euContinuous.readiness.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euContinuous.grade").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/continuous/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euContinuous.ok").value(true))
                .andExpect(jsonPath("$.euContinuous.dryRun").value(false))
                .andExpect(jsonPath("$.euContinuous.runId").value(notNullValue()))
                .andExpect(jsonPath("$.euContinuous.scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/continuous/runs")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euContinuous.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euContinuous.items[0].mode").value("eu-continuous"))
                .andExpect(jsonPath("$.euContinuous.items[0].scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.grade").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.modules").isArray());
    }
}
