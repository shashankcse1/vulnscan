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
        "spring.datasource.url=jdbc:h2:mem:wave434447;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave434447ScalePolishPhase7ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void scalePolishPhase7Endpoints() throws Exception {
        mvc.perform(post("/api/v1/scale/findings/suite/plan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"labCap\":10000}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingsScaleSuite.wave").value(434))
                .andExpect(jsonPath("$.findingsScaleSuite.phaseCount").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/findings/keyset")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":20}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingKeyset.wave").value(435))
                .andExpect(jsonPath("$.findingKeyset.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/tenants/backup/plan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantBackup.wave").value(436));

        mvc.perform(post("/api/v1/tenants/restore/plan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantRestore.wave").value(437));

        mvc.perform(post("/api/v1/ops/multi-region/health/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.multiRegionHealth.wave").value(438))
                .andExpect(jsonPath("$.multiRegionHealth.passed").value(true));

        mvc.perform(post("/api/v1/findings/export.xlsx")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingsExcelExport.wave").value(439))
                .andExpect(jsonPath("$.findingsExcelExport.rowCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/exports/codecharta")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.codeChartaExport.wave").value(440))
                .andExpect(jsonPath("$.codeChartaExport.nodeCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/digests/channels/preview")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"channel\":\"slack\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.digestChannel.wave").value(441));

        mvc.perform(get("/api/v1/findings/seed/notes")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(442))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/faraday/workspaces/import-deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.faradayImportDeepen.wave").value(443));

        mvc.perform(post("/api/v1/scale/findings/list-slo/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"p95BudgetMs\":5000}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingListSlo.wave").value(444))
                .andExpect(jsonPath("$.findingListSlo.passed").value(true));

        mvc.perform(post("/api/v1/ops/scale-polish/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scalePolishBoard.wave").value(445))
                .andExpect(jsonPath("$.scalePolishBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"SCALE\",\"BACKUP\",\"HEALTH\",\"EXPORT\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxScalePolishFails\":999,\"minScalePolishSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.scalePolishBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='FINDINGS_SCALE_SUITE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SCALE_POLISH_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_SCALE_BACKUP_HEALTH_EXPORT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='MULTI_REGION_HEALTH_LITE')]", hasSize(1)));
    }
}
