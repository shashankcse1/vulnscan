package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sigstore92;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SigstoreProvenanceApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindEvaluateExportAndSummary() throws Exception {
        mvc.perform(post("/api/v1/supply-chain/sigstore/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/supply-chain/sigstore/catalog")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));

        MvcResult listed = mvc.perform(get("/api/v1/supply-chain/sigstore/catalog")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        var items = mapper.readTree(listed.getResponse().getContentAsString()).path("items");
        String trustedId = null;
        String untrustedId = null;
        for (var n : items) {
            if ("trusted-gha".equals(n.path("name").asText())) trustedId = n.path("id").asText();
            if ("untrusted-builder".equals(n.path("name").asText())) untrustedId = n.path("id").asText();
        }
        if (trustedId == null) throw new AssertionError("trusted-gha missing");
        if (untrustedId == null) throw new AssertionError("untrusted-builder missing");

        mvc.perform(post("/api/v1/supply-chain/sigstore/catalog/" + trustedId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").value(notNullValue()));

        mvc.perform(post("/api/v1/supply-chain/sigstore/catalog/" + trustedId + "/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(true))
                .andExpect(jsonPath("$.verificationId").value(notNullValue()));

        mvc.perform(post("/api/v1/supply-chain/sigstore/catalog/" + untrustedId + "/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false));

        mvc.perform(get("/api/v1/supply-chain/sigstore/evaluations")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)));

        mvc.perform(get("/api/v1/supply-chain/sigstore/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csv").value(notNullValue()))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/supply-chain/sigstore/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attestations").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.verificationRuns").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.lastPassed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.lastFailed").value(greaterThanOrEqualTo(1)));
    }
}
