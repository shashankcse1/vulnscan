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
        "spring.datasource.url=jdbc:h2:mem:wave420433;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave420433EuProductizationPhase6ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void euProductizationPhase6Endpoints() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/evidence/completeness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceCompleteness.wave").value(420))
                .andExpect(jsonPath("$.euEvidenceCompleteness.overallPercent").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence/wizard")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"role\":\"manufacturer\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceWizard.wave").value(421))
                .andExpect(jsonPath("$.euEvidenceWizard.stepCount").value(greaterThanOrEqualTo(5)));

        mvc.perform(post("/api/v1/compliance/cra/art11/binder")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt11Binder.wave").value(422));

        mvc.perform(post("/api/v1/compliance/dora/tlpt/campaigns/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraTlptCampaigns.wave").value(423));

        mvc.perform(get("/api/v1/compliance/nis2/csirt/templates")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(424))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/auditor-pack/replay")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAuditorReplayPack.wave").value(425))
                .andExpect(jsonPath("$.euAuditorReplayPack.artifactCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/counsel-pack/i18n/completeness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselI18n.wave").value(426));

        mvc.perform(post("/api/v1/compliance/mssp/white-label/pdf/preview")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"brandName\":\"Lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspWhiteLabelPdf.wave").value(427));

        mvc.perform(post("/api/v1/compliance/eu/authority/edelivery/simulate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"memberState\":\"DE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAuthorityEdelivery.wave").value(428))
                .andExpect(jsonPath("$.euAuthorityEdelivery.passed").value(true));

        mvc.perform(post("/api/v1/compliance/cra/portal/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craPortalBoard.wave").value(429));

        mvc.perform(post("/api/v1/compliance/eu/entities/rollup")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euMultiEntityRollup.wave").value(430))
                .andExpect(jsonPath("$.euMultiEntityRollup.entityCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/productization/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProductizationBoard.wave").value(431))
                .andExpect(jsonPath("$.euProductizationBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"DOC\",\"PORTAL\",\"AUTHORITY\",\"TLPT\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxProductizationFails\":999,\"minProductizationSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.euProductizationBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_EVIDENCE_COMPLETENESS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_PRODUCTIZATION_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_DOC_PORTAL_AUTHORITY_TLPT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='DORA_TLPT_CAMPAIGN_LITE')]", hasSize(1)));
    }
}
