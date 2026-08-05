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

/** Wave 170 — EU Compliance Control Center deepen IV contract (Waves 166–169 surfaces). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu170;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceControlCenterDeepen4ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void controlCenterDeepen4SummaryContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/public-risk-classes/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicRiskClass.wave").value(166))
                .andExpect(jsonPath("$.publicRiskClass.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/bundle-capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleCapsule.wave").value(167))
                .andExpect(jsonPath("$.euBundleCapsule.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/bundle-capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleCapsule.wave").value(167));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaBoard.wave").value(168))
                .andExpect(jsonPath("$.euSlaBoard.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaBoard.wave").value(168));

        mvc.perform(get("/api/v1/compliance/csaf/public-index/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafPublicIndex.wave").value(169))
                .andExpect(jsonPath("$.csafPublicIndex.cue").value(notNullValue()));
    }
}
