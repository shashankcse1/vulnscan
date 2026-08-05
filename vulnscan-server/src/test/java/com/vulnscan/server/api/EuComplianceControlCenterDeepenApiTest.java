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

/** Wave 155 — EU Compliance Control Center deepen contract (readiness + Wave 146–150 summaries). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu155;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterDeepenApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterDeepenReadinessAndSummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.grade").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/docs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.wave").value(146))
                .andExpect(jsonPath("$.doc.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/support-watches/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatch.wave").value(147))
                .andExpect(jsonPath("$.supportWatch.cue").value(notNullValue()));
    }
}
