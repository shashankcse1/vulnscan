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
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:wave329335;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave329335OssEvidenceDeepen4ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void art13SecretsArt20GateNucleiBridges() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-terrascan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.taggedFindings[0].designTags[0]").value("CRA-Art13"))
                .andExpect(jsonPath("$.craDesignTags.wave").value(329));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-tfsec")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.taggedFindings[0].designTags[0]").value("CRA-Art13"))
                .andExpect(jsonPath("$.craDesignTags.wave").value(330));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-gitleaks")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.wave").value(331));

        mvc.perform(post("/api/v1/compliance/cra/art20/evidence/from-trivy")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt20Evidence.mappedObligations").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"ART20\"],\"minArt20Evidence\":1,\"maxGaps\":0,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.art20Sca.art20Met").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/nis2/incidents/from-nuclei")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EarlyWarning.earlyWarningCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2EarlyWarning.wave").value(333));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-trufflehog")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.taggedFindings[0].designTags", hasItem("CRA-Art13")))
                .andExpect(jsonPath("$.craDesignTags.wave").value(334));
    }
}
