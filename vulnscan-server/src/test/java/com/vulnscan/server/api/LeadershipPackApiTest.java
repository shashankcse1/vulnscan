package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:leadership;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class LeadershipPackApiTest {

    @Autowired MockMvc mvc;

    @Test
    void briefScorecardBoardPackHonestGapsOk() throws Exception {
        mvc.perform(get("/api/v1/cnapp/leadership/brief").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilityCount").value(8))
                .andExpect(jsonPath("$.capabilities", hasSize(8)))
                .andExpect(jsonPath("$.cue").exists())
                .andExpect(jsonPath("$.compositeScore").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/scorecard").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dimensions", hasSize(6)))
                .andExpect(jsonPath("$.grade").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/board-pack").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scorecard").exists())
                .andExpect(jsonPath("$.board").exists())
                .andExpect(jsonPath("$.businessContext").exists())
                .andExpect(jsonPath("$.nextActions").isArray());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps", hasSize(greaterThanOrEqualTo(6))))
                .andExpect(jsonPath("$.gaps[?(@.code=='WEEK_OPS_CLOSE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='PATH_COMPLETE_WEEK_OPS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CVD_REPORTER_STATUS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='DORA_CONCENTRATION_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CAPSULE_CUSTODY_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='COUNSEL_I18N_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='NIS2_ART21_MEASURES_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='DORA_TLPT_ICT_INCIDENT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CRA_PRODUCT_LINE_ROLLUP_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SCHEDULED_WEEK_OPS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='NIS2_ENTITY_MEASURES_COVERAGE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='KUBESCAPE_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='KICS_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='GATEKEEPER_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='FALCO_NIS2_EARLY_WARNING_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CRA_SBOM_FRESHNESS_GATE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='COSIGN_DOC_BIND_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='PROWLER_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='PROWLER_DORA_CONCENTRATION_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SARIF_MERGE_BOARD_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SARIF_EU_ARTICLE_TAGS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SOVEREIGN_OFFLINE_PACK_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_EVIDENCE_CI_GATE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='PROWLER_NIS2_ART21_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SARIF_COUNSEL_AUTHORITY_EXCERPT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_EVIDENCE_GITLAB_GATE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='TRIVY_GRYPE_EVAL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CRA_PORTAL_SBOM_FRESHNESS_CUE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='WEEK_OPS_SARIF_EVIDENCE_DIGEST_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CHECKOV_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SEMGREP_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='KUBE_BENCH_ART21_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_SARIF_TAGS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='COSIGN_SYFT_ATTEST_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SARIF_DD_MSSP_COUNSEL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='TRIVY_ART20_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='GRYPE_ART20_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='GATEKEEPER_ART21_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='KYVERNO_EVAL_ART21_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='HADOLINT_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='DOCKLE_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='TERRASCAN_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='TFSEC_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='GITLEAKS_EVAL_ART13_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_ART20_SCA_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='NUCLEI_NIS2_EARLY_WARNING_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='TRUFFLEHOG_EVAL_ART13_LITE')]", hasSize(1)));
    }

    @Test
    void wave28LeadersDepthOk() throws Exception {
        mvc.perform(get("/api/v1/cnapp/leadership/depth-brief").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilityCount").value(7))
                .andExpect(jsonPath("$.completenessPercent").exists());

        mvc.perform(post("/api/v1/cnapp/leadership/scorecard/snapshot").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshotId").exists())
                .andExpect(jsonPath("$.compositeScore").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/scorecard/trends").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/leadership/business-context-risk").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.vulns").isArray());

        mvc.perform(get("/api/v1/cnapp/leadership/platform-completeness").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matrix", hasSize(greaterThanOrEqualTo(8))));

        mvc.perform(get("/api/v1/cnapp/leadership/evidence-pack").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sections").exists());
    }
}
