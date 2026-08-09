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
        "spring.datasource.url=jdbc:h2:mem:wave476489;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave476489EuSovereignTrustPhase10ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void sovereignTrustPhase10Endpoints() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/residency/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dataResidency.wave").value(476))
                .andExpect(jsonPath("$.dataResidency.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/transfer-impact/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transferImpact.wave").value(477));

        mvc.perform(post("/api/v1/ops/tenant-boundary/attest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantBoundary.wave").value(478))
                .andExpect(jsonPath("$.tenantBoundary.passed").value(true));

        mvc.perform(post("/api/v1/ops/tenant-backup/custody")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantBackupCustody.wave").value(479));

        mvc.perform(post("/api/v1/ops/webhooks/delivery-slo/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.webhookDeliverySlo.wave").value(480))
                .andExpect(jsonPath("$.webhookDeliverySlo.passed").value(true));

        mvc.perform(post("/api/v1/ops/imports/parser-coverage")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.importParserCoverage.wave").value(481))
                .andExpect(jsonPath("$.importParserCoverage.parserCount").value(greaterThanOrEqualTo(5)));

        mvc.perform(post("/api/v1/ops/aspm/correlation/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aspmCorrelation.wave").value(482));

        mvc.perform(post("/api/v1/compliance/cra/portal/artifact-freshness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craPortalArtifactFreshness.wave").value(483));

        mvc.perform(post("/api/v1/compliance/eu/entities/residency-rollup")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.entityResidencyRollup.wave").value(484));

        mvc.perform(post("/api/v1/compliance/eu/evaluator/rfp-pack")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluatorRfpPack.wave").value(485))
                .andExpect(jsonPath("$.evaluatorRfpPack.answerCount").value(greaterThanOrEqualTo(5)));

        mvc.perform(post("/api/v1/compliance/eu/sovereign/scorecard-bridge")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignScorecardBridge.wave").value(486))
                .andExpect(jsonPath("$.sovereignScorecardBridge.passed").value(true));

        mvc.perform(post("/api/v1/ops/sovereign-trust/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignTrustBoard.wave").value(487))
                .andExpect(jsonPath("$.sovereignTrustBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"RESIDENCY\",\"BOUNDARY\",\"WEBHOOK\",\"ASPM\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxSovereignFails\":999,\"minSovereignSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.sovereignTrustBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='DATA_RESIDENCY_POLICY_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SOVEREIGN_TRUST_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_RESIDENCY_BOUNDARY_WEBHOOK_ASPM_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='WEBHOOK_DELIVERY_SLO_LITE')]", hasSize(1)));
    }
}
