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

/** Wave 175 — EU Compliance Control Center deepen V contract (Waves 171–174 surfaces). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu175;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterDeepen5ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterDeepen5SummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.wave").value(171))
                .andExpect(jsonPath("$.euSlaAlerts.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.wave").value(171));

        mvc.perform(get("/api/v1/compliance/cra/portal/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicPortal.wave").value(172))
                .andExpect(jsonPath("$.publicPortal.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/eu-scorecard-capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.wave").value(173))
                .andExpect(jsonPath("$.msspEuCapsule.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/eu-scorecard-capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.wave").value(173));

        mvc.perform(get("/api/v1/compliance/eu/trends/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.wave").value(174))
                .andExpect(jsonPath("$.euTrends.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/trends/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.wave").value(174));
    }
}
