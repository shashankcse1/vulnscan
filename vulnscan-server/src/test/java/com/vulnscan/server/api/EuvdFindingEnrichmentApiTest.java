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
        "spring.datasource.url=jdbc:h2:mem:euvd153;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuvdFindingEnrichmentApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncEnrichSummaryAndReadiness() throws Exception {
        mvc.perform(post("/api/v1/integrations/euvd/enrichments/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.mode").value("enrichment-forceSeed"))
                .andExpect(jsonPath("$.euvdEnrichment.labFindingSeeded").value(1))
                .andExpect(jsonPath("$.euvdEnrichment.enrich.matched").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/euvd/enrichments/enrich")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"limit\":20}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.scanned").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euvdEnrichment.matched").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/euvd/enrichments")
                        .header("X-API-Key", "test-key")
                        .param("status", "MATCHED"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euvdEnrichment.items[0].euvdId").value(notNullValue()))
                .andExpect(jsonPath("$.euvdEnrichment.items[0].cve").value("CVE-2021-44228"));

        mvc.perform(get("/api/v1/integrations/euvd/enrichments/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.matched").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euvdEnrichment.localCache").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euvdEnrichment.wave").value(153));

        mvc.perform(get("/api/v1/integrations/euvd/enrichments/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.matched").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euvdEnrichment.localCache").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/integrations/euvd/enrichments")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        String findingId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("euvdEnrichment").path("items").path(0).path("findingId").asText();

        mvc.perform(get("/api/v1/integrations/euvd/enrichments/by-finding/" + findingId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.found").value(true))
                .andExpect(jsonPath("$.euvdEnrichment.enrichment.status").value("MATCHED"));

        mvc.perform(post("/api/v1/integrations/euvd/enrichments/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euvdEnrichment.enrich.matched").value(greaterThanOrEqualTo(1)));
    }
}
