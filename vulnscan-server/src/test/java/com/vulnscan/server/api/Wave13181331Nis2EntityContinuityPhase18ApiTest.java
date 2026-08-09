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
        "spring.datasource.url=jdbc:h2:mem:wave13181331;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13181331Nis2EntityContinuityPhase18ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void nis2EntityContinuityPhase18Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/nis2/entity/classifier-wizard")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EntityClassifierWizard.wave").value(1318))
                .andExpect(jsonPath("$.nis2EntityClassifierWizard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/nis2/art23/sla-heatmaps")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art23SlaHeatmaps.wave").value(1321))
                .andExpect(jsonPath("$.nis2Art23SlaHeatmaps.passed").value(true));

        mvc.perform(post("/api/v1/compliance/nis2/csirt/directory-import")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2CsirtDirectoryImport.wave").value(1323))
                .andExpect(jsonPath("$.nis2CsirtDirectoryImport.passed").value(true));

        mvc.perform(post("/api/v1/compliance/nis2/entity/cross-border-rollup")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2CrossBorderEntityRollup.wave").value(1326))
                .andExpect(jsonPath("$.nis2CrossBorderEntityRollup.passed").value(true));

        mvc.perform(post("/api/v1/ops/nis2-entity/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EntityContinuityBoard.wave").value(1329))
                .andExpect(jsonPath("$.nis2EntityContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.nis2EntityContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"CLASSIF\",\"ART23\",\"CSIRT\",\"XBORDER\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxNis2EntityFails\":999,\"minNis2EntitySensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.nis2EntityContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='NIS2_ENTITY_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_CLASSIF_ART23_CSIRT_XBORDER_LITE')]", hasSize(1)));
    }
}
