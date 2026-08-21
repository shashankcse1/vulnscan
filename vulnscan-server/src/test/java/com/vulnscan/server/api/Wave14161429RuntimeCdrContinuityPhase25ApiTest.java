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
        "spring.datasource.url=jdbc:h2:mem:wave14161429;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave14161429RuntimeCdrContinuityPhase25ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void runtimeCdrContinuityPhase25Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/runtime/wazuh/art21-bridge")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeWazuhArt21Bridge.wave").value(1416))
                .andExpect(jsonPath("$.runtimeWazuhArt21Bridge.passed").value(true));

        mvc.perform(post("/api/v1/compliance/runtime/osquery/job-queue")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeOsqueryJobQueue.wave").value(1418))
                .andExpect(jsonPath("$.runtimeOsqueryJobQueue.passed").value(true));

        mvc.perform(post("/api/v1/compliance/runtime/mitre/attack-heatmap")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeMitreAttackHeatmap.wave").value(1424))
                .andExpect(jsonPath("$.runtimeMitreAttackHeatmap.passed").value(true));

        mvc.perform(post("/api/v1/compliance/runtime/drift/container-sbom")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeContainerDriftSbom.wave").value(1422))
                .andExpect(jsonPath("$.runtimeContainerDriftSbom.passed").value(true));

        mvc.perform(post("/api/v1/ops/runtime-cdr/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeCdrContinuityBoard.wave").value(1427))
                .andExpect(jsonPath("$.runtimeCdrContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.runtimeCdrContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"WAZUH\",\"OSQUERY\",\"ATTCK\",\"DRIFT\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxRuntimeCdrFails\":999,\"minRuntimeCdrSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.runtimeCdrContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='RUNTIME_CDR_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_WAZUH_OSQUERY_ATTCK_DRIFT_LITE')]", hasSize(1)));
    }
}
