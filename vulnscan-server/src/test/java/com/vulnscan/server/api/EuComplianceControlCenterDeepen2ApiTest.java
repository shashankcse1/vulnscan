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

/** Wave 160 — EU Compliance Control Center deepen II contract (Waves 151–159 surfaces). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu160;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterDeepen2ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterDeepen2SummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.docScore").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.publicTransparencyScore").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/public-docs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.wave").value(151))
                .andExpect(jsonPath("$.publicDoc.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/public-index/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicIndex.wave").value(156))
                .andExpect(jsonPath("$.publicIndex.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/support-watches/digest-deepen/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatchDigest.wave").value(157))
                .andExpect(jsonPath("$.supportWatchDigest.scheduleEvent").value("digest.cra-support-watch"));

        mvc.perform(get("/api/v1/compliance/nis2/authority-capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityCapsule.wave").value(159))
                .andExpect(jsonPath("$.authorityCapsule.cue").value(notNullValue()));
    }
}
