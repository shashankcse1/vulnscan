package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:wave13461359;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13461359SovereignContinuityPhase20ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void sovereignContinuityPhase20Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/sovereign/residency/policy-dsl")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignResidencyPolicyDsl.wave").value(1346))
                .andExpect(jsonPath("$.sovereignResidencyPolicyDsl.passed").value(true));

        mvc.perform(post("/api/v1/compliance/sovereign/tia/wizard")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignTransferImpactWizard.wave").value(1347))
                .andExpect(jsonPath("$.sovereignTransferImpactWizard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/sovereign/airgap/usb-manifest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignAirGapUsbManifest.wave").value(1351))
                .andExpect(jsonPath("$.sovereignAirGapUsbManifest.passed").value(true));

        mvc.perform(post("/api/v1/compliance/sovereign/offline/cve-freshness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignOfflineCveFreshness.wave").value(1352))
                .andExpect(jsonPath("$.sovereignOfflineCveFreshness.passed").value(true));

        mvc.perform(post("/api/v1/ops/sovereign/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignContinuityBoard.wave").value(1357))
                .andExpect(jsonPath("$.sovereignContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.sovereignContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"LOCALITY\",\"SCHREMS\",\"EGRESS\",\"OFFFEED\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxSovereignFails\":999,\"minSovereignSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.sovereignContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='SOVEREIGN_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_LOCALITY_SCHREMS_EGRESS_OFFFEED_LITE')]", hasSize(1)));
    }
}
