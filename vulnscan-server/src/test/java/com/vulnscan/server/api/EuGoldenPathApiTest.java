package com.vulnscan.server.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave 191/193/194/195 — EU golden path contract: status → dry-run plan → live advance
 * (each step calling the real EU service) → week-ops digest → evaluator brief.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu191;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuGoldenPathApiTest {

    private static final String KEY = "test-key";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    @Test
    void statusPlansAdvancesDigestsAndBriefsTheGoldenPath() throws Exception {
        // --- Wave 191: status with no run synthesizes from live readiness
        Map<String, Object> initial = path(get("/api/v1/compliance/eu/path/status"));
        assertThat(initial.get("status")).isEqualTo("NOT_STARTED");
        assertThat(initial.get("synthesized")).isEqualTo(true);
        assertThat(initial.get("completedSteps")).isEqualTo(0);
        assertThat(initial.get("totalSteps")).isEqualTo(8);
        assertThat(String.valueOf(initial.get("nextAction")))
                .isEqualTo("POST /advance to run ONBOARD_PRODUCT");
        assertThat(steps(initial)).hasSize(8);
        assertThat(steps(initial).get(0).get("code")).isEqualTo("ONBOARD_PRODUCT");

        // --- advance defaults to dryRun: it plans the next step without persisting anything
        mvc.perform(post("/api/v1/compliance/eu/path/advance")
                        .header("X-API-Key", KEY)
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.dryRun").value(true))
                .andExpect(jsonPath("$.euPath.executed").value(false))
                .andExpect(jsonPath("$.euPath.step").value("ONBOARD_PRODUCT"))
                .andExpect(jsonPath("$.euPath.plan.service").value("CraNis2EvidenceService"))
                .andExpect(jsonPath("$.euPath.plan.available").value(true))
                .andExpect(jsonPath("$.euPath.completedSteps").value(0))
                .andExpect(jsonPath("$.euPath.runId").value(org.hamcrest.Matchers.nullValue()));

        assertThat(path(get("/api/v1/compliance/eu/path/status")).get("completedSteps")).isEqualTo(0);

        // --- live advance through the whole path; every step must call a real service
        List<Map<String, Object>> executed = new ArrayList<>();
        int previousCompleted = 0;
        for (int i = 0; i < 8; i++) {
            Map<String, Object> res = advanceLive();
            assertThat(res.get("executed")).isEqualTo(true);
            assertThat(res.get("dryRun")).isEqualTo(false);
            assertThat(res.get("runId")).isNotNull();

            int completed = intVal(res.get("completedSteps"));
            assertThat(completed)
                    .as("advance(dryRun=false) must move the run forward")
                    .isGreaterThan(previousCompleted);
            previousCompleted = completed;
            executed.add(res);
        }

        assertThat(executed.stream().map(r -> String.valueOf(r.get("step"))).toList())
                .containsExactly("ONBOARD_PRODUCT", "READINESS_GRADE", "ARTICLE_BIND", "CLOSE_SLA_CVD",
                        "AUTHORITY_PACK", "SEAL_CAPSULE", "AIRGAP_FRESH", "PUBLIC_TRANSPARENCY");

        // --- real (non-cue) fields per step
        Map<String, Object> onboard = result(executed.get(0));
        assertThat(onboard.get("service")).isEqualTo("CraNis2EvidenceService");
        assertThat(intVal(onboard.get("products"))).isGreaterThanOrEqualTo(1);
        assertThat(intVal(onboard.get("obligationsTotal"))).isGreaterThanOrEqualTo(1);
        assertThat(intVal(onboard.get("obligationsEvaluated"))).isGreaterThanOrEqualTo(1);

        Map<String, Object> grade = result(executed.get(1));
        assertThat(grade.get("scorePercent"))
                .as("READINESS_GRADE must carry a live composite score")
                .isNotNull();
        assertThat(dbl(grade.get("scorePercent"))).isGreaterThan(0.0);
        assertThat(grade.get("grade")).isNotNull();
        assertThat(grade.get("snapshotId")).isNotNull();

        Map<String, Object> articles = result(executed.get(2));
        assertThat(articles.get("service")).isEqualTo("EuArticleTraceabilityService");
        assertThat(intVal(articles.get("bindingsHashed"))).isGreaterThanOrEqualTo(1);

        Map<String, Object> sla = result(executed.get(3));
        Map<String, Object> slaOpen = map(sla.get("openCounts"));
        assertThat(slaOpen).isNotEmpty();
        assertThat(slaOpen.get("slaAlertsOpen")).isInstanceOf(Number.class);
        assertThat(slaOpen.get("cvdOpenCases")).isInstanceOf(Number.class);

        Map<String, Object> packs = result(executed.get(4));
        assertThat(intVal(packs.get("packsGenerated"))).isGreaterThanOrEqualTo(1);
        assertThat(intVal(packs.get("packsTotal"))).isGreaterThanOrEqualTo(1);

        Map<String, Object> capsule = result(executed.get(5));
        assertThat(capsule.get("sealed")).isEqualTo(true);
        assertThat(String.valueOf(capsule.get("payloadHash"))).hasSizeGreaterThan(32);
        assertThat(capsule.get("signatureAlg")).isNotNull();

        Map<String, Object> airGap = result(executed.get(6));
        assertThat(airGap.get("service")).isEqualTo("AirGapCatalogApplianceService");
        assertThat(airGap.get("freshnessStatus")).isNotNull();

        Map<String, Object> transparency = result(executed.get(7));
        assertThat(transparency.get("transparencyScorePercent")).isNotNull();

        // --- status now reflects persisted step results
        Map<String, Object> done = path(get("/api/v1/compliance/eu/path/status"));
        assertThat(done.get("status")).isEqualTo("COMPLETE");
        assertThat(done.get("completedSteps")).isEqualTo(8);
        assertThat(done.get("currentStep")).isEqualTo("PUBLIC_TRANSPARENCY");
        assertThat(String.valueOf(done.get("nextAction"))).contains("Path complete");
        assertThat(map(steps(done).get(1).get("result")).get("scorePercent"))
                .as("step results are persisted, not recomputed cues")
                .isNotNull();

        mvc.perform(get("/api/v1/compliance/eu/path/summary").header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.runs").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euPath.runsComplete").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euPath.completedSteps").value(8))
                .andExpect(jsonPath("$.euPath.scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/path/readiness").header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.available").value(true))
                .andExpect(jsonPath("$.euPath.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.grade").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.completedSteps").value(8));

        // --- Wave 193: week-ops digest aggregates live open counts
        Map<String, Object> digest = path(post("/api/v1/compliance/eu/path/weekly-digest")
                .contentType("application/json").content("{}"));
        assertThat(digest.get("dryRun")).isEqualTo(true);
        Map<String, Object> openCounts = map(digest.get("openCounts"));
        for (String key : List.of("slaAlertsOpen", "trendAlertsOpen", "articleGapCount",
                "airGapStaleCount", "isolationDrillOpen", "acceptanceOpen",
                "qesReturnOpen", "evaluatorShareOpen", "pathStepsOpen", "totalOpen")) {
            assertThat(openCounts.get(key)).as(key + " must be a live numeric count")
                    .isInstanceOf(Number.class);
        }
        assertThat(intVal(openCounts.get("pathStepsOpen"))).isZero();
        assertThat(intVal(openCounts.get("slaAlertsOpen")))
                .as("CLOSE_SLA_CVD seeded real SLA board alerts")
                .isGreaterThanOrEqualTo(1);
        assertThat(map(digest.get("sources")).get("slaAlertsOpen"))
                .isEqualTo("EuSlaBoardAlertService.summary");
        assertThat(String.valueOf(digest.get("narrative"))).contains("EU week-ops");
        assertThat(map(digest.get("notify")).get("dryRun")).isEqualTo(true);

        mvc.perform(post("/api/v1/compliance/eu/path/weekly-digest")
                        .header("X-API-Key", KEY)
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.dryRun").value(false))
                .andExpect(jsonPath("$.euPath.wave").value(274))
                .andExpect(jsonPath("$.euPath.weekOpsCloseHint")
                        .value("POST /api/v1/compliance/eu/path/week-ops-close"))
                .andExpect(jsonPath("$.euPath.openCounts.totalOpen").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euPath.openCounts.qesReturnOpen").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.openCounts.evaluatorShareOpen").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.openCounts.acceptanceAgeHours").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.openCounts.evaluatorShareAgeHours").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.notify.dryRun").value(false));
        assertThat(String.valueOf(digest.get("narrative"))).containsAnyOf("week-ops-close", "EU week-ops");

        // Wave 228/250/273 — role-flavored next-action cues (+ week-ops-close when path complete)
        Map<String, Object> msspStatus = path(get("/api/v1/compliance/eu/path/status?role=mssp"));
        assertThat(String.valueOf(msspStatus.get("nextAction"))).contains("MSSP");
        assertThat(String.valueOf(msspStatus.get("nextAction"))).contains("week-ops-close");
        Map<String, Object> doraStatus = path(get("/api/v1/compliance/eu/path/status?role=dora-fi"));
        assertThat(String.valueOf(doraStatus.get("nextAction"))).containsAnyOf("DORA", "dora", "supervisory");
        assertThat(String.valueOf(doraStatus.get("nextAction"))).contains("week-ops-close");
        Map<String, Object> mfgStatus = path(get("/api/v1/compliance/eu/path/status?role=manufacturer"));
        assertThat(String.valueOf(mfgStatus.get("nextAction"))).containsAnyOf("counsel", "QES", "qes", "manufacturer");
        assertThat(String.valueOf(mfgStatus.get("nextAction"))).contains("week-ops-close");
        assertThat(mfgStatus.get("completedSteps")).isEqualTo(8);

        // Wave 256/260/266 — week-ops close dry-run (isolation + acceptance once + share)
        Map<String, Object> close = path(post("/api/v1/compliance/eu/path/week-ops-close")
                .contentType("application/json")
                .content("{\"dryRun\":true,\"role\":\"manufacturer\"}"));
        assertThat(close.get("dryRun")).isEqualTo(true);
        assertThat(close.get("wave")).isEqualTo(266);
        assertThat(close.get("shareWave")).isEqualTo(248);
        assertThat(close.get("skipAcceptance")).isEqualTo(true);
        assertThat(map(close.get("isolation")).get("available")).isEqualTo(true);
        assertThat(map(close.get("acceptance")).get("available")).isEqualTo(true);
        assertThat(map(close.get("share")).get("available")).isEqualTo(true);
        assertThat(map(close.get("share")).get("skipAcceptance")).isEqualTo(true);
        assertThat(map(close.get("path")).get("role")).isEqualTo("manufacturer");
        assertThat(map(close.get("path")).get("nextAction")).isNotNull();

        Map<String, Object> closeMssp = path(post("/api/v1/compliance/eu/path/week-ops-close")
                .contentType("application/json")
                .content("{\"dryRun\":true,\"role\":\"mssp\"}"));
        assertThat(map(closeMssp.get("path")).get("role")).isEqualTo("mssp");
        assertThat(String.valueOf(map(closeMssp.get("path")).get("nextAction"))).contains("MSSP");

        // Wave 266 — live persist close + envelope clarity
        Map<String, Object> closeLive = path(post("/api/v1/compliance/eu/path/week-ops-close")
                .contentType("application/json")
                .content("{\"dryRun\":false,\"role\":\"manufacturer\"}"));
        assertThat(closeLive.get("dryRun")).isEqualTo(false);
        assertThat(closeLive.get("wave")).isEqualTo(266);
        assertThat(closeLive.get("shareWave")).isEqualTo(248);
        assertThat(closeLive.get("skipAcceptance")).isEqualTo(true);
        assertThat(map(closeLive.get("share")).get("skipAcceptance")).isEqualTo(true);
        assertThat(map(closeLive.get("path")).get("role")).isEqualTo("manufacturer");

        // --- Wave 194: evaluator brief merges honest gaps with the live path
        Map<String, Object> brief = path(get("/api/v1/compliance/eu/path/evaluator-brief"));
        List<?> honestGaps = (List<?>) brief.get("honestGaps");
        assertThat(honestGaps).isNotEmpty();
        assertThat(map(honestGaps.get(0)).get("code")).isNotNull();
        assertThat(brief.get("gaps")).isEqualTo(honestGaps);
        assertThat(brief.get("scorePercent")).isNotNull();
        assertThat(brief.get("completedSteps")).isEqualTo(8);
        assertThat(map(brief.get("articleScore")).get("scorePercent")).isNotNull();
        assertThat(steps(map(brief.get("path")))).hasSize(8);
        assertThat(String.valueOf(brief.get("disclaimer")))
                .contains("Not an analyst rating");
        assertThat(String.valueOf(brief.get("narrative"))).contains("EU readiness scores");

        // --- named step replay stays on the fixed catalogue
        mvc.perform(post("/api/v1/compliance/eu/path/advance")
                        .header("X-API-Key", KEY)
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"step\":\"SEAL_CAPSULE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.step").value("SEAL_CAPSULE"))
                .andExpect(jsonPath("$.euPath.plan.service").value("SignedEvidenceCapsuleService"));
    }

    private Map<String, Object> advanceLive() throws Exception {
        return path(post("/api/v1/compliance/eu/path/advance")
                .contentType("application/json").content("{\"dryRun\":false}"));
    }

    private Map<String, Object> path(org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder rb)
            throws Exception {
        String json = mvc.perform(rb.header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Map<String, Object> body = mapper.readValue(json, new TypeReference<>() { });
        return map(body.get("euPath"));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> steps(Map<String, Object> status) {
        return (List<Map<String, Object>>) status.get("steps");
    }

    private static Map<String, Object> result(Map<String, Object> advance) {
        return map(advance.get("result"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : Map.of();
    }

    private static int intVal(Object v) {
        return v instanceof Number n ? n.intValue() : 0;
    }

    private static double dbl(Object v) {
        return v instanceof Number n ? n.doubleValue() : 0.0;
    }
}
