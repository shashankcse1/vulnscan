package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 145 — EU Compliance Control Center contract (readiness + modules + summary). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu135;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterReadinessModulesSummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.grade").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.modules").isArray())
                .andExpect(jsonPath("$.euCompliance.modules", hasSize(greaterThanOrEqualTo(5))))
                .andExpect(jsonPath("$.euCompliance.scoringFormula").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/modules")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.count").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.euCompliance.items[0].code").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.items[0].status").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.modulesTotal").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.euCompliance.cue").value(notNullValue()));
    }
}
