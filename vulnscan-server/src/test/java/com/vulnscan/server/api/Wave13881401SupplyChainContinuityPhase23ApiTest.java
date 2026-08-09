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
        "spring.datasource.url=jdbc:h2:mem:wave13881401;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13881401SupplyChainContinuityPhase23ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void supplyChainContinuityPhase23Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/supply/guac/collector-adapter")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supplyGuacCollectorAdapter.wave").value(1388))
                .andExpect(jsonPath("$.supplyGuacCollectorAdapter.passed").value(true));

        mvc.perform(post("/api/v1/compliance/supply/blast-radius/query")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supplyBlastRadiusQuery.wave").value(1389))
                .andExpect(jsonPath("$.supplyBlastRadiusQuery.passed").value(true));

        mvc.perform(post("/api/v1/compliance/supply/allstar/posture-sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supplyAllStarPostureSync.wave").value(1394))
                .andExpect(jsonPath("$.supplyAllStarPostureSync.passed").value(true));

        mvc.perform(post("/api/v1/compliance/supply/zizmor/actions-bridge")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supplyZizmorActionsBridge.wave").value(1395))
                .andExpect(jsonPath("$.supplyZizmorActionsBridge.passed").value(true));

        mvc.perform(post("/api/v1/ops/supply-chain/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supplyChainContinuityBoard.wave").value(1399))
                .andExpect(jsonPath("$.supplyChainContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.supplyChainContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"GUAC\",\"BLAST\",\"ALLSTAR\",\"ZIZMOR\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxSupplyFails\":999,\"minSupplySensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.supplyChainContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='SUPPLY_CHAIN_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_GUAC_BLAST_ALLSTAR_ZIZMOR_LITE')]", hasSize(1)));
    }
}
