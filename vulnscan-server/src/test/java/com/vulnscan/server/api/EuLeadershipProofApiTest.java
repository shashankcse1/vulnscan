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

/** Wave 203 — EU leadership proof dashboard contract. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu203;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuLeadershipProofApiTest {

    @Autowired MockMvc mvc;

    @Test
    void proofDashboardContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/proof")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(246))
                .andExpect(jsonPath("$.euProof.compositeScorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.pathCompletionPercent").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.articleCoveragePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.airGapFreshnessStatus").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.msspIsolationPass").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.msspIsolation.crossTenantDenied").value(true))
                .andExpect(jsonPath("$.euProof.qesReturn").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.airGapReceipt").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.cue").value(notNullValue()));
    }
}
