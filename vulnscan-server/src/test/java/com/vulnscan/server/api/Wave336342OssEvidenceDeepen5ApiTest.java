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
        "spring.datasource.url=jdbc:h2:mem:wave336342;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave336342OssEvidenceDeepen5ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void art21EarlyWarningArt20GateBridges() throws Exception {
        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-kube-hunter")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(336));

        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-osquery")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(337));

        mvc.perform(post("/api/v1/compliance/nis2/incidents/from-wazuh")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EarlyWarning.earlyWarningCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2EarlyWarning.wave").value(338));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"ART21\"],\"minArt21Present\":1,\"maxGaps\":0,\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true))
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.frameworks.art21Measures.present").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-falco")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(340));

        mvc.perform(post("/api/v1/compliance/cra/art20/evidence/from-openvex")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craArt20Evidence.mappedObligations").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craArt20Evidence.euArticleTags", hasItem("CRA-Art20")))
                .andExpect(jsonPath("$.craArt20Evidence.wave").value(341));
    }
}
