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
        "spring.datasource.url=jdbc:h2:mem:wave322328;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave322328OssEvidenceDeepen3ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void art20Art21Art13Bridges() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/art20/evidence/from-trivy")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt20Evidence.mappedObligations").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craArt20Evidence.euArticleTags", hasItem("CRA-Art20")))
                .andExpect(jsonPath("$.craArt20Evidence.wave").value(322));

        mvc.perform(post("/api/v1/compliance/cra/art20/evidence/from-grype")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt20Evidence.mappedObligations").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craArt20Evidence.wave").value(323));

        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-gatekeeper")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(324));

        mvc.perform(post("/api/v1/integrations/kyverno/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(325));

        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-kyverno")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(325));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-hadolint")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.taggedFindings[0].designTags[0]").value("CRA-Art13"))
                .andExpect(jsonPath("$.craDesignTags.wave").value(326));

        mvc.perform(post("/api/v1/compliance/cra/design-tags/from-dockle")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craDesignTags.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craDesignTags.taggedFindings[0].designTags[0]").value("CRA-Art13"))
                .andExpect(jsonPath("$.craDesignTags.wave").value(327));
    }
}
