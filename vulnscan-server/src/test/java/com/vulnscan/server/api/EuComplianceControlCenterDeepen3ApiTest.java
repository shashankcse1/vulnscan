package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 165 — EU Compliance Control Center deepen III contract (Waves 161–164 surfaces). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu165;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterDeepen3ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterDeepen3SummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/risk-classes/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.wave").value(161))
                .andExpect(jsonPath("$.craRiskClass.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/risk-classes/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.wave").value(161));

        mvc.perform(get("/api/v1/compliance/cvd/intake/triage/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvdTriage.wave").value(162))
                .andExpect(jsonPath("$.cvdTriage.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/dora/supervisory-capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraCapsule.wave").value(163))
                .andExpect(jsonPath("$.doraCapsule.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/dora/supervisory-capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraCapsule.wave").value(163));

        mvc.perform(get("/api/v1/compliance/eu/bundles/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundle.wave").value(164))
                .andExpect(jsonPath("$.euBundle.cue").value(notNullValue()));
    }
}
