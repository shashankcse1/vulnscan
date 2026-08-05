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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:kubescape294;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class KubescapeEvaluateApiTest {

    @Autowired MockMvc mvc;

    @Test
    void evaluateAndArt21EvidenceBridge() throws Exception {
        mvc.perform(post("/api/v1/integrations/kubescape/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":true,\"framework\":\"NSA\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.failed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(294))
                .andExpect(jsonPath("$.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/nis2/art21/evidence/from-kubescape")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"framework\":\"NSA\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Art21Evidence.mappedMeasures").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Art21Evidence.wave").value(294));
    }
}
