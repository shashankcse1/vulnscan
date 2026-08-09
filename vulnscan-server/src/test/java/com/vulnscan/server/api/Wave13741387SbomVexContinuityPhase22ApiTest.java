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
        "spring.datasource.url=jdbc:h2:mem:wave13741387;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave13741387SbomVexContinuityPhase22ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void sbomVexContinuityPhase22Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/sbom/inventory/graph")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomBomInventoryGraph.wave").value(1374))
                .andExpect(jsonPath("$.sbomBomInventoryGraph.passed").value(true));

        mvc.perform(post("/api/v1/compliance/sbom/vdr/cyclonedx-author")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomCyclonedxVdrAuthoring.wave").value(1375))
                .andExpect(jsonPath("$.sbomCyclonedxVdrAuthoring.passed").value(true));

        mvc.perform(post("/api/v1/compliance/sbom/vex/csaf-roundtrip")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomCsafVexRoundTrip.wave").value(1376))
                .andExpect(jsonPath("$.sbomCsafVexRoundTrip.passed").value(true));

        mvc.perform(post("/api/v1/compliance/sbom/vex/openvex-preview")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomOpenVexAuthorPreview.wave").value(1377))
                .andExpect(jsonPath("$.sbomOpenVexAuthorPreview.passed").value(true));

        mvc.perform(post("/api/v1/ops/sbom-vex/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomVexContinuityBoard.wave").value(1385))
                .andExpect(jsonPath("$.sbomVexContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.sbomVexContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"BOMINV\",\"VDR\",\"CSAF\",\"CELIC\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxSbomVexFails\":999,\"minSbomVexSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.sbomVexContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='SBOM_VEX_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_BOMINV_VDR_CSAF_CELIC_LITE')]", hasSize(1)));
    }
}
