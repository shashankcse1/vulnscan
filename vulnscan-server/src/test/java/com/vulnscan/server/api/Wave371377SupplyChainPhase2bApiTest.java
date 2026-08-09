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
        "spring.datasource.url=jdbc:h2:mem:wave371377;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave371377SupplyChainPhase2bApiTest {

    @Autowired MockMvc mvc;

    @Test
    void supplyChainPhase2bEndpoints() throws Exception {
        mvc.perform(post("/api/v1/integrations/chainguard/art13/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.chainguardArt13Board.wave").value(371))
                .andExpect(jsonPath("$.chainguardArt13Board.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-chainguard")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.wave").value(371));

        mvc.perform(post("/api/v1/integrations/zizmor/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.zizmor.wave").value(372))
                .andExpect(jsonPath("$.zizmor.findingCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-zizmor")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.wave").value(372))
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/cnapp/attack-paths/canvas")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attackPathCanvas.wave").value(373))
                .andExpect(jsonPath("$.attackPathCanvas.nodeCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.attackPathCanvas.nodes").isArray());

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-scorecard")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"minScore\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.wave").value(374))
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/supply-chain/guac/blast-radius")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"maxHops\":3,\"seed\":\"portfolio:default\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.guacBlastRadius.wave").value(375))
                .andExpect(jsonPath("$.guacBlastRadius.reachedCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"SCORECARD\",\"SLSA\",\"RELEASE\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxScorecardFailures\":999,\"maxSlsaBelowMin\":999,"
                                + "\"maxFailedChecks\":99,\"minScore\":0,\"minSlsaLevel\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.openssfScorecard").exists())
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.slsaLevelBoard").exists())
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.releaseChecklist").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='CHAINGUARD_ART13_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='ZIZMOR_GHA_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='ATTACK_PATH_CANVAS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SCORECARD_ART13_EVIDENCE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='GUAC_BLAST_RADIUS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_SCORECARD_SLSA_RELEASE_LITE')]", hasSize(1)));
    }
}
