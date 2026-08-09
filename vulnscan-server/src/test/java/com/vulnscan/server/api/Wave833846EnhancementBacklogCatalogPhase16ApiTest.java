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
        "spring.datasource.url=jdbc:h2:mem:wave833846;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave833846EnhancementBacklogCatalogPhase16ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void enhancementBacklogCatalogCoversAll8000() throws Exception {
        mvc.perform(post("/api/v1/enhancements/catalog/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementCatalogSync.wave").value(518))
                .andExpect(jsonPath("$.enhancementCatalogSync.count").value(8000))
                .andExpect(jsonPath("$.enhancementCatalogSync.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"id\":\"E8000\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvaluate.wave").value(519))
                .andExpect(jsonPath("$.enhancementEvaluate.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/evaluate-range")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"from\":3001,\"to\":8000}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvaluateRange.count").value(5000))
                .andExpect(jsonPath("$.enhancementEvaluateRange.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/evaluate-range")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"from\":1,\"to\":8000}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementEvaluateRange.count").value(8000))
                .andExpect(jsonPath("$.enhancementEvaluateRange.passed").value(true));

        mvc.perform(post("/api/v1/enhancements/domains/rollup")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementDomainRollup.domainCount").value(20))
                .andExpect(jsonPath("$.enhancementDomainRollup.passed").value(true));

        mvc.perform(post("/api/v1/ops/enhancements/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"from\":1,\"to\":8000}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementBacklogBoard.wave").value(529))
                .andExpect(jsonPath("$.enhancementBacklogBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"ENH\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxEnhFails\":999,\"minEnhSensors\":1,\"enhFrom\":1,\"enhTo\":8000}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.enhancementBacklogBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='ENHANCEMENT_BACKLOG_CATALOG_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='ENHANCEMENT_BACKLOG_WAVE4_5K_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_ENH_LITE')]", hasSize(1)));
    }
}
