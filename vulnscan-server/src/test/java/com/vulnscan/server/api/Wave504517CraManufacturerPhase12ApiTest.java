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
        "spring.datasource.url=jdbc:h2:mem:wave504517;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave504517CraManufacturerPhase12ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void craManufacturerPhase12Endpoints() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/art13/checklist")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt13Checklist.wave").value(504))
                .andExpect(jsonPath("$.craArt13Checklist.passed").value(true));

        mvc.perform(post("/api/v1/compliance/cra/art11/obligation-calendar")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt11Calendar.wave").value(505));

        mvc.perform(post("/api/v1/compliance/cra/support-period/countdown")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craSupportCountdown.wave").value(506));

        mvc.perform(post("/api/v1/compliance/cra/product-class/taxonomy")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craProductClassTaxonomy.wave").value(507));

        mvc.perform(post("/api/v1/compliance/cra/doc/locale-shell")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDocLocaleShell.wave").value(508));

        mvc.perform(post("/api/v1/compliance/cra/doc/revision-diff")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDocRevisionDiff.wave").value(509));

        mvc.perform(post("/api/v1/compliance/cra/cvd/intake-sla")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craCvdIntakeSla.wave").value(510));

        mvc.perform(post("/api/v1/compliance/cra/cvd/embargo-timer")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craCvdEmbargoTimer.wave").value(511));

        mvc.perform(post("/api/v1/compliance/cra/art14/update-publish")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt14UpdatePublish.wave").value(512));

        mvc.perform(post("/api/v1/compliance/cra/art21/policy-templates")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt21PolicyTemplates.wave").value(513));

        mvc.perform(post("/api/v1/compliance/cra/manufacturer/raci")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craManufacturerRaci.wave").value(514));

        mvc.perform(post("/api/v1/ops/cra-manufacturer/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craManufacturerBoard.wave").value(515))
                .andExpect(jsonPath("$.craManufacturerBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"ART13\",\"CVD\",\"DOCSHELL\",\"SUPPORT\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxCraMfgFails\":999,\"minCraMfgSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.craManufacturerBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='CRA_ART13_CHECKLIST_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CRA_MANUFACTURER_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_ART13_CVD_DOCSHELL_SUPPORT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CRA_CVD_INTAKE_SLA_LITE')]", hasSize(1)));
    }
}
