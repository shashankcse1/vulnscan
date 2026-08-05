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

/** Wave 180 — EU Compliance Control Center deepen VI contract (Waves 176–179 surfaces). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu180;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterDeepen6ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterDeepen6SummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/sla-board/capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.wave").value(176))
                .andExpect(jsonPath("$.euSlaCapsule.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.wave").value(176));

        mvc.perform(get("/api/v1/compliance/eu/trends/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.wave").value(177))
                .andExpect(jsonPath("$.euTrendAlerts.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/trends/alerts/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrendAlerts.wave").value(177));

        mvc.perform(get("/api/v1/compliance/cra/portal/trends/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.portalTrendCue.wave").value(178))
                .andExpect(jsonPath("$.portalTrendCue.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/portal/trends/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.portalTrendCue.wave").value(178));

        mvc.perform(get("/api/v1/compliance/eu/bundles/enrichment/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.wave").value(179))
                .andExpect(jsonPath("$.euBundleEnrichment.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/bundles/enrichment/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.wave").value(179));
    }
}
