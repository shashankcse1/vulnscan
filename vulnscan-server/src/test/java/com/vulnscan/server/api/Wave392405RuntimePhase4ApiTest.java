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
        "spring.datasource.url=jdbc:h2:mem:wave392405;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave392405RuntimePhase4ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void runtimePhase4Endpoints() throws Exception {
        mvc.perform(post("/api/v1/integrations/wazuh/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wazuh.wave").value(392));

        mvc.perform(post("/api/v1/integrations/falco/ci-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"maxCritical\":999,\"maxHigh\":999}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.falcoCiGate.wave").value(393))
                .andExpect(jsonPath("$.falcoCiGate.passed").value(true));

        mvc.perform(post("/api/v1/integrations/osquery/jobs")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.osqueryJobs.wave").value(394));

        mvc.perform(post("/api/v1/cnapp/runtime/join-scores")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeJoinScores.wave").value(395))
                .andExpect(jsonPath("$.runtimeJoinScores.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/cnapp/runtime/kill-chain")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeKillChain.wave").value(396));

        mvc.perform(post("/api/v1/runtime/ebpf/ingest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"engine\":\"TETRAGON\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ebpfIngest.wave").value(397));

        mvc.perform(post("/api/v1/cnapp/runtime/container-drift")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.containerDrift.wave").value(398));

        mvc.perform(post("/api/v1/cnapp/runtime/suppressions/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeSuppressions.wave").value(399));

        mvc.perform(post("/api/v1/cnapp/runtime/stix/export")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeStix.wave").value(400))
                .andExpect(jsonPath("$.runtimeStix.bundle.type").value("bundle"));

        mvc.perform(post("/api/v1/cnapp/runtime/attack-heatmap")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeAttackHeatmap.wave").value(401))
                .andExpect(jsonPath("$.runtimeAttackHeatmap.tacticCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/cnapp/runtime/incident-timeline")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":20}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeIncidentTimeline.wave").value(402));

        mvc.perform(post("/api/v1/cnapp/runtime/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimeBoard.wave").value(403))
                .andExpect(jsonPath("$.runtimeBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"RUNTIME\",\"CDR\",\"FALCO\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxRuntimeFails\":999,\"minRuntimeSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.runtimeBoard").exists());

        mvc.perform(post("/api/v1/cnapp/runtime/playbooks/reload")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runtimePlaybooks.wave").value(405))
                .andExpect(jsonPath("$.runtimePlaybooks.reloaded").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='WAZUH_EVAL_ART21_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='RUNTIME_EVIDENCE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_RUNTIME_CDR_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='RUNTIME_PLAYBOOK_TEMPLATES_LITE')]", hasSize(1)));
    }
}
