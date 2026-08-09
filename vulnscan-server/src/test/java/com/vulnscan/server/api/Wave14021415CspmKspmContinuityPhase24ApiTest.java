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
        "spring.datasource.url=jdbc:h2:mem:wave14021415;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave14021415CspmKspmContinuityPhase24ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void cspmKspmContinuityPhase24Surface() throws Exception {
        mvc.perform(post("/api/v1/compliance/cspm/scout/import")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cspmScoutSuiteImport.wave").value(1402))
                .andExpect(jsonPath("$.cspmScoutSuiteImport.passed").value(true));

        mvc.perform(post("/api/v1/compliance/cspm/steampipe/sql-library")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cspmSteampipeSqlLibrary.wave").value(1403))
                .andExpect(jsonPath("$.cspmSteampipeSqlLibrary.passed").value(true));

        mvc.perform(post("/api/v1/compliance/cspm/toxic-combo/library")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cspmToxicComboLibrary.wave").value(1409))
                .andExpect(jsonPath("$.cspmToxicComboLibrary.passed").value(true));

        mvc.perform(post("/api/v1/compliance/kspm/admission/report-only")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kspmAdmissionReportOnly.wave").value(1411))
                .andExpect(jsonPath("$.kspmAdmissionReportOnly.passed").value(true));

        mvc.perform(post("/api/v1/ops/cspm-kspm/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cspmKspmContinuityBoard.wave").value(1413))
                .andExpect(jsonPath("$.cspmKspmContinuityBoard.sensorCount").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.cspmKspmContinuityBoard.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"SCOUT\",\"STEAM\",\"TOXIC\",\"ADMITR\"],\"maxGaps\":999,"
                                + "\"dryRun\":true,\"maxCspmKspmFails\":999,\"minCspmKspmSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.cspmKspmContinuityBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='CSPM_KSPM_CONTINUITY_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_SCOUT_STEAM_TOXIC_ADMITR_LITE')]", hasSize(1)));
    }
}
