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
        "spring.datasource.url=jdbc:h2:mem:wave448461;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave448461OperatorPlatformPhase8ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void operatorPlatformPhase8Endpoints() throws Exception {
        mvc.perform(post("/api/v1/ops/reference-kit/self-check")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.referenceKitSelfCheck.wave").value(448))
                .andExpect(jsonPath("$.referenceKitSelfCheck.passed").value(true));

        mvc.perform(post("/api/v1/ops/airgap-kit/completeness")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.airGapKitCompleteness.wave").value(449))
                .andExpect(jsonPath("$.airGapKitCompleteness.passed").value(true));

        mvc.perform(post("/api/v1/ops/audit-log/export")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"format\":\"ndjson\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.auditLogExport.wave").value(450));

        mvc.perform(post("/api/v1/ops/prometheus/catalog")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.prometheusMetricsCatalog.wave").value(451))
                .andExpect(jsonPath("$.prometheusMetricsCatalog.metricCount").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/ops/rate-limit/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rateLimitAbuseBoard.wave").value(452));

        mvc.perform(post("/api/v1/ops/tenant-isolation/probe")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantIsolationProbe.wave").value(453))
                .andExpect(jsonPath("$.tenantIsolationProbe.passed").value(true));

        mvc.perform(post("/api/v1/ops/capsules/verify-batch/deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"local\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsuleVerifyBatchDeepen.wave").value(454));

        mvc.perform(post("/api/v1/ops/golden-path/sla/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.goldenPathSlaBoard.wave").value(455));

        mvc.perform(post("/api/v1/ops/week-ops/calendar/deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.weekOpsCalendarDeepen.wave").value(456));

        mvc.perform(post("/api/v1/ops/policy-packs/drift")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policyPackDrift.wave").value(457));

        mvc.perform(post("/api/v1/ops/findings/dedupe/deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingDedupeDeepen.wave").value(458));

        mvc.perform(post("/api/v1/ops/operator/board")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.operatorBoard.wave").value(459))
                .andExpect(jsonPath("$.operatorBoard.sensorCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"OPS\",\"AIRGAP\",\"ISOLATION\",\"METRICS\"],\"maxGaps\":999,\"dryRun\":true,"
                                + "\"maxOperatorFails\":999,\"minOperatorSensors\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.operatorBoard").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='REFERENCE_KIT_SELF_CHECK_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='OPERATOR_EVIDENCE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_OPS_AIRGAP_ISOLATION_METRICS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='TENANT_ISOLATION_PROBE_LITE')]", hasSize(1)));
    }
}
