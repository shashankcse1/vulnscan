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
        "spring.datasource.url=jdbc:h2:mem:wave406419;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave406419CiDxPhase5ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void ciDxPhase5Endpoints() throws Exception {
        mvc.perform(post("/api/v1/ci/pipeline/plan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forge\":\"github\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciPipelinePlan.wave").value(406))
                .andExpect(jsonPath("$.ciPipelinePlan.stepCount").value(greaterThanOrEqualTo(4)));

        mvc.perform(post("/api/v1/ci/pipeline/plan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forge\":\"gitlab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciPipelinePlan.wave").value(407));

        mvc.perform(post("/api/v1/ci/pr/annotate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciPrAnnotate.wave").value(408))
                .andExpect(jsonPath("$.ciPrAnnotate.annotationCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/path-owners")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciPathOwners.wave").value(409));

        mvc.perform(post("/api/v1/ci/sca-cache/plan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciScaCache.wave").value(410));

        mvc.perform(post("/api/v1/ci/policy-packs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciPolicyPacks.wave").value(411))
                .andExpect(jsonPath("$.ciPolicyPacks.seeded").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/break-glass/request")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"reason\":\"test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciBreakGlass.wave").value(412));

        mvc.perform(post("/api/v1/ci/fix-pr/metrics")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fixPrMetrics.wave").value(413));

        mvc.perform(post("/api/v1/ci/sca/reachability/deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scaReachabilityDeepen.wave").value(414))
                .andExpect(jsonPath("$.scaReachabilityDeepen.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/push-protection/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"provider\":\"gitea\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pushProtectionForge.wave").value(415))
                .andExpect(jsonPath("$.pushProtectionForge.blockCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/ci/dx/sdk-status")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dxSdkStatus.wave").value(416))
                .andExpect(jsonPath("$.dxSdkStatus.sdkCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/webhooks/outbox")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.webhookOutbox.wave").value(417));

        mvc.perform(post("/api/v1/ci/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ciDxBoard.wave").value(418))
                .andExpect(jsonPath("$.ciDxBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"CI\",\"DX\",\"PIPELINE\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxCiFails\":999,\"minCiSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.ciDxBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='CI_PIPELINE_PLAN_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CI_DX_EVIDENCE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_CI_DX_PIPELINE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='WEBHOOK_OUTBOX_LITE')]", hasSize(1)));
    }
}
