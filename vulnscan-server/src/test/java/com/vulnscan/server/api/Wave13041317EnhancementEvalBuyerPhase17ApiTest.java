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
        "spring.datasource.url=jdbc:h2:mem:wave13041317;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13041317EnhancementEvalBuyerPhase17ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void enhancementEvalBuyerPhase17Surface() throws Exception {
        mvc.perform(post("/api/v1/enhancements/eval/competitive-matrix")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvalCompetitiveMatrix.wave").value(1304))
                .andExpect(jsonPath("$.enhancementEvalCompetitiveMatrix.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/eval/buyer-diligence")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvalBuyerDiligence.wave").value(1305))
                .andExpect(jsonPath("$.enhancementEvalBuyerDiligence.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/eval/roi-calculator")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvalRoiCalculator.wave").value(1306))
                .andExpect(jsonPath("$.enhancementEvalRoiCalculator.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/eval/poc-checklist")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvalPocChecklist.wave").value(1307))
                .andExpect(jsonPath("$.enhancementEvalPocChecklist.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/ga/readiness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementGaReadiness.wave").value(1308))
                .andExpect(jsonPath("$.enhancementGaReadiness.passed").value(true));

        mvc.perform(post("/api/v1/ops/enhancements/eval-buyer/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvalBuyerBoard.wave").value(1309))
                .andExpect(jsonPath("$.enhancementEvalBuyerBoard.sensorCount").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.enhancementEvalBuyerBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"EVAL\",\"BUYER\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxEvalFails\":999,\"minEvalSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.enhancementEvalBuyerBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='ENHANCEMENT_EVAL_BUYER_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_EVAL_BUYER_LITE')]", hasSize(1)));
    }
}
