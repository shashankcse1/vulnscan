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
        "spring.datasource.url=jdbc:h2:mem:eu179;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuAuditorBundleEnrichmentApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncEnrichSummaryReadinessListFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/bundles/enrichment/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.canEnrich").value(true))
                .andExpect(jsonPath("$.euBundleEnrichment.wave").value(179))
                .andExpect(jsonPath("$.euBundleEnrichment.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/bundles/enrichment/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.enrichmentsCreated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euBundleEnrichment.enrich.enriched").value(true))
                .andExpect(jsonPath("$.euBundleEnrichment.wave").value(179));

        mvc.perform(get("/api/v1/compliance/eu/bundles/enrichment/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.total").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euBundleEnrichment.latestBundleId").value(notNullValue()))
                .andExpect(jsonPath("$.euBundleEnrichment.wave").value(179));

        mvc.perform(get("/api/v1/compliance/eu/bundles/enrichment")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euBundleEnrichment.items[0].bundleId").value(notNullValue()))
                .andExpect(jsonPath("$.euBundleEnrichment.items[0].enrichment.sla").exists());

        mvc.perform(post("/api/v1/compliance/eu/bundles/enrichment/enrich")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundleEnrichment.dryRun").value(true))
                .andExpect(jsonPath("$.euBundleEnrichment.wouldEnrich").value(true));
    }
}
