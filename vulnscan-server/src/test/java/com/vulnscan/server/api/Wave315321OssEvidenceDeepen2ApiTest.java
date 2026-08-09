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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:wave315321;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave315321OssEvidenceDeepen2ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void checkovSemgrepKubeBenchCosignAndDdExport() throws Exception {
        mvc.perform(post("/api/v1/integrations/checkov/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(315));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-checkov")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.taggedFindings[0].designTags[0]").value("CRA-Art13"))
                .andExpect(jsonPath("$.craDesignTags.wave").value(315));

        mvc.perform(post("/api/v1/integrations/semgrep/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.failedRules").isArray())
                .andExpect(jsonPath("$.wave").value(316));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-semgrep")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.wave").value(316));

        mvc.perform(post("/api/v1/integrations/kube-bench/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(317));

        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-kube-bench")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(317));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"SARIF\"],\"maxGaps\":0,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(false))
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.sarifMerge").exists());

        mvc.perform(post("/api/v1/aspm/sarif-merge/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true}"))
                .andExpect(status().isOk());
        mvc.perform(post("/api/v1/aspm/sarif-merge/tag-articles")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"SARIF\"],\"maxUntagged\":999,\"minTagged\":1,\"maxGaps\":0,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.sarifMerge.taggedCount")
                        .value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/cosign/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(319));

        mvc.perform(post("/api/v1/integrations/syft/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(319));

        mvc.perform(post("/api/v1/compliance/cra/sbom-attest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true,\"imageRef\":\"lab/app:1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomAttest.provenanceHash").value(notNullValue()))
                .andExpect(jsonPath("$.sbomAttest.sbomDigest").value(notNullValue()))
                .andExpect(jsonPath("$.sbomAttest.wave").value(319));

        mvc.perform(get("/api/v1/aspm/sarif-merge/export?format=defectdojo")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarifMerge.format").value("DEFECTDOJO_FINDINGS"))
                .andExpect(jsonPath("$.sarifMerge.findings[0].tags").isArray())
                .andExpect(jsonPath("$.sarifMerge.wave").value(320));
    }
}
