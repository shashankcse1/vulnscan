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
        "spring.datasource.url=jdbc:h2:mem:wave13601373;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13601373AspmFindingLifecyclePhase21ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void aspmFindingLifecyclePhase21Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/aspm/parser/universal-spi")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aspmUniversalParserSpi.wave").value(1360))
                .andExpect(jsonPath("$.aspmUniversalParserSpi.passed").value(true));

        mvc.perform(post("/api/v1/compliance/aspm/fingerprint/v2")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aspmFingerprintV2.wave").value(1361))
                .andExpect(jsonPath("$.aspmFingerprintV2.passed").value(true));

        mvc.perform(post("/api/v1/compliance/aspm/sla/clocks")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aspmFindingSlaClocks.wave").value(1368))
                .andExpect(jsonPath("$.aspmFindingSlaClocks.passed").value(true));

        mvc.perform(post("/api/v1/compliance/aspm/triage/playbooks")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aspmAutoTriagePlaybooks.wave").value(1370))
                .andExpect(jsonPath("$.aspmAutoTriagePlaybooks.passed").value(true));

        mvc.perform(post("/api/v1/ops/aspm-lifecycle/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aspmFindingLifecycleBoard.wave").value(1371))
                .andExpect(jsonPath("$.aspmFindingLifecycleBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.aspmFindingLifecycleBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"TRIAGE\",\"DEDUPE\",\"OWNR\",\"FSLA\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxAspmLifecycleFails\":999,\"minAspmLifecycleSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.aspmFindingLifecycleBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='ASPM_FINDING_LIFECYCLE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_TRIAGE_DEDUPE_OWNR_FSLA_LITE')]", hasSize(1)));
    }
}
