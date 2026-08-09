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
        "spring.datasource.url=jdbc:h2:mem:wave13321345;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13321345DoraIctContinuityPhase19ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void doraIctContinuityPhase19Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/dora/ict/risk-register")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraIctRiskRegister.wave").value(1332))
                .andExpect(jsonPath("$.doraIctRiskRegister.passed").value(true));

        mvc.perform(post("/api/v1/compliance/dora/tpp/concentration-board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraTppConcentrationBoard.wave").value(1334))
                .andExpect(jsonPath("$.doraTppConcentrationBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/dora/incident/major-pack")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraMajorIncidentPack.wave").value(1336))
                .andExpect(jsonPath("$.doraMajorIncidentPack.passed").value(true));

        mvc.perform(post("/api/v1/compliance/dora/tlpt/readiness-scorer")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraTlptReadinessScorer.wave").value(1338))
                .andExpect(jsonPath("$.doraTlptReadinessScorer.passed").value(true));

        mvc.perform(post("/api/v1/ops/dora-ict/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraIctContinuityBoard.wave").value(1343))
                .andExpect(jsonPath("$.doraIctContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.doraIctContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"ICTREG\",\"TPP\",\"MAJOR\",\"RESIL\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxDoraIctFails\":999,\"minDoraIctSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.doraIctContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='DORA_ICT_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_ICTREG_TPP_MAJOR_RESIL_LITE')]", hasSize(1)));
    }
}
