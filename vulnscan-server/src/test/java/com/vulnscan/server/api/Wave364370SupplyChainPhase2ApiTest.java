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
        "spring.datasource.url=jdbc:h2:mem:wave364370;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave364370SupplyChainPhase2ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void supplyChainPhase2Endpoints() throws Exception {
        mvc.perform(post("/api/v1/supply-chain/guac/collect")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.guacCollect.wave").value(364));

        mvc.perform(post("/api/v1/integrations/openssf-scorecard/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"minScore\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openssfScorecard.wave").value(365))
                .andExpect(jsonPath("$.openssfScorecard.repoCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/allstar/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allStar.wave").value(366));

        mvc.perform(post("/api/v1/supply-chain/slsa/level-tracker/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.slsaLevelTrackerSync.wave").value(367));

        mvc.perform(post("/api/v1/supply-chain/slsa/level-tracker/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"minLevel\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.slsaLevelBoard.wave").value(367))
                .andExpect(jsonPath("$.slsaLevelBoard.subjectCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/supply-chain/attestations/store/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attestationStoreSync.wave").value(368));

        mvc.perform(post("/api/v1/supply-chain/release-checklist/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"maxFailedChecks\":99,\"minScore\":0,\"minSlsaLevel\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.releaseChecklist.wave").value(369))
                .andExpect(jsonPath("$.releaseChecklist.checkCount").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.releaseChecklist.passed").value(true));

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='GUAC_COLLECTOR_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='OPENSF_SCORECARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='ALLSTAR_POLICY_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SLSA_LEVEL_TRACKER_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='ATTESTATION_STORE_LAB_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='RELEASE_CHECKLIST_LITE')]", hasSize(1)));
    }
}
