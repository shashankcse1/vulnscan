package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sbom298;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicSbomFreshnessGateApiTest {

    @Autowired MockMvc mvc;

    @Test
    void summaryAndEvaluateWithForceSeed() throws Exception {
        mvc.perform(get("/api/v1/compliance/cra/public-sboms/freshness-gate/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomFreshnessGate.wave").value(298))
                .andExpect(jsonPath("$.sbomFreshnessGate.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/public-sboms/freshness-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomFreshnessGate.freshness").value(notNullValue()))
                .andExpect(jsonPath("$.sbomFreshnessGate.ageHours").exists())
                .andExpect(jsonPath("$.sbomFreshnessGate.recommendRescan").exists())
                .andExpect(jsonPath("$.sbomFreshnessGate.wave").value(298));
    }
}
