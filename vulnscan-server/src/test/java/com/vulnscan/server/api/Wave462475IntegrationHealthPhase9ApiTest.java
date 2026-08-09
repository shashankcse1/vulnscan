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
        "spring.datasource.url=jdbc:h2:mem:wave462475;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave462475IntegrationHealthPhase9ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void integrationHealthPhase9Endpoints() throws Exception {
        mvc.perform(post("/api/v1/ops/connectors/health")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.connectorHealth.wave").value(462))
                .andExpect(jsonPath("$.connectorHealth.passed").value(true));

        mvc.perform(post("/api/v1/ops/evidence-retention/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evidenceRetention.wave").value(463));

        mvc.perform(post("/api/v1/ops/capabilities/matrix")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilityMatrix.wave").value(464))
                .andExpect(jsonPath("$.capabilityMatrix.enabledCount").value(greaterThanOrEqualTo(4)));

        mvc.perform(post("/api/v1/ops/dr/runbook")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.drRunbook.wave").value(465));

        mvc.perform(post("/api/v1/ops/secrets/rotation/checklist")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secretsRotation.wave").value(466));

        mvc.perform(post("/api/v1/ops/rbac/matrix/export")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rbacMatrix.wave").value(467));

        mvc.perform(post("/api/v1/ops/config/drift")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.configDrift.wave").value(468));

        mvc.perform(post("/api/v1/ops/self-scan/cve/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.selfScanCveBoard.wave").value(469));

        mvc.perform(post("/api/v1/ops/shipped-oss/licenses")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.shippedOssLicenses.wave").value(470));

        mvc.perform(post("/api/v1/ops/support-bundle/generate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportBundle.wave").value(471));

        mvc.perform(post("/api/v1/ops/upgrade/readiness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upgradeReadiness.wave").value(472))
                .andExpect(jsonPath("$.upgradeReadiness.passed").value(true));

        mvc.perform(post("/api/v1/ops/integration-health/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.integrationHealthBoard.wave").value(473))
                .andExpect(jsonPath("$.integrationHealthBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"CONNECTOR\",\"RETENTION\",\"RBAC\",\"UPGRADE\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxIntegrationFails\":999,\"minIntegrationSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.integrationHealthBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='CONNECTOR_HEALTH_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='INTEGRATION_HEALTH_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_CONNECTOR_RETENTION_RBAC_UPGRADE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='UPGRADE_READINESS_LITE')]", hasSize(1)));
    }
}
