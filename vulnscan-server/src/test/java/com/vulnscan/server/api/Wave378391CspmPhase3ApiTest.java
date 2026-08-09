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
        "spring.datasource.url=jdbc:h2:mem:wave378391;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave378391CspmPhase3ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void cspmPhase3Endpoints() throws Exception {
        mvc.perform(post("/api/v1/integrations/scoutsuite/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scoutSuite.wave").value(378))
                .andExpect(jsonPath("$.scoutSuite.findingCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/steampipe/query")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"queryId\":\"aws_public_s3\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.steampipeQuery.wave").value(379))
                .andExpect(jsonPath("$.steampipeQuery.rowCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/openscap/ingest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openScapIngest.wave").value(380));

        mvc.perform(post("/api/v1/integrations/prowler/evaluate/live")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.prowlerLive.wave").value(381));

        mvc.perform(post("/api/v1/integrations/kubescape/evaluate/live")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kubescapeLive.wave").value(382));

        mvc.perform(post("/api/v1/cnapp/assets/timeline")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"days\":30,\"limit\":20}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cloudAssetTimeline.wave").value(383))
                .andExpect(jsonPath("$.cloudAssetTimeline.eventCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/cnapp/asm/exposure/watch")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"minRiskScore\":70}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.asmExposureWatch.wave").value(384));

        mvc.perform(post("/api/v1/cnapp/toxic-combos/reload")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.toxicComboReload.wave").value(385))
                .andExpect(jsonPath("$.toxicComboReload.reloaded").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/cspm/control-map/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cspmControlMapSync.wave").value(386));

        mvc.perform(post("/api/v1/integrations/admission/report-ingest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.admissionReportIngest.wave").value(387))
                .andExpect(jsonPath("$.admissionReportIngest.mode").value("REPORT_ONLY"));

        mvc.perform(post("/api/v1/cnapp/cspm/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cspmBoard.wave").value(388))
                .andExpect(jsonPath("$.cspmBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/cnapp/attack-paths/canvas/export")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"includeCspm\":true,\"format\":\"graphviz\",\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attackPathExport.wave").value(389))
                .andExpect(jsonPath("$.attackPathExport.dot").exists());

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"CSPM\",\"KSPM\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxCspmFails\":999,\"minCspmSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.cspmBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='SCOUTSUITE_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CSPM_EVIDENCE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_CSPM_KSPM_LITE')]", hasSize(1)));
    }
}
