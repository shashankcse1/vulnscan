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
        "spring.datasource.url=jdbc:h2:mem:wave490503;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave490503EuContinuousAssurancePhase11ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void continuousAssurancePhase11Endpoints() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/continuous/assurance-pulse")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.continuousAssurancePulse.wave").value(490))
                .andExpect(jsonPath("$.continuousAssurancePulse.passed").value(true));

        mvc.perform(post("/api/v1/compliance/eu/sla/assurance-board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAssuranceBoard.wave").value(491));

        mvc.perform(post("/api/v1/compliance/eu/counsel/handoff-pack")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.counselHandoffPack.wave").value(492));

        mvc.perform(post("/api/v1/compliance/eu/qes/handoff-deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.qesHandoffDeepen.wave").value(493));

        mvc.perform(post("/api/v1/compliance/nis2/authority/handoff-pack")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityHandoffPack.wave").value(494));

        mvc.perform(post("/api/v1/compliance/eu/auditor/handoff-enrich")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.auditorHandoffEnrich.wave").value(495));

        mvc.perform(post("/api/v1/compliance/eu/trends/assurance")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.readinessTrendAssurance.wave").value(496));

        mvc.perform(post("/api/v1/compliance/cra/portal/continuous-cue")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.manufacturerContinuousPortal.wave").value(497));

        mvc.perform(post("/api/v1/compliance/eu/articles/counsel-bridge")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.articleCounselBridge.wave").value(498));

        mvc.perform(post("/api/v1/compliance/eu/golden-path/assurance")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.goldenPathAssurance.wave").value(499));

        mvc.perform(post("/api/v1/ops/capsules/handoff-verify")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsuleHandoffVerify.wave").value(500));

        mvc.perform(post("/api/v1/ops/continuous-assurance/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.continuousAssuranceBoard.wave").value(501))
                .andExpect(jsonPath("$.continuousAssuranceBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"ASSURANCE\",\"COUNSEL\",\"HANDOFF\",\"TREND\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxAssuranceFails\":999,\"minAssuranceSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.continuousAssuranceBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='CONTINUOUS_ASSURANCE_PULSE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CONTINUOUS_ASSURANCE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_ASSURANCE_COUNSEL_HANDOFF_TREND_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='COUNSEL_HANDOFF_PACK_LITE')]", hasSize(1)));
    }
}
