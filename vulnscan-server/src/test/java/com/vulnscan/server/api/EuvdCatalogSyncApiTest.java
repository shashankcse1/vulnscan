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
        "spring.datasource.url=jdbc:h2:mem:euvd136;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuvdCatalogSyncApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindPullMappedLookupAndSummary() throws Exception {
        mvc.perform(post("/api/v1/integrations/euvd/feeds/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("feeds-forceSeed"))
                .andExpect(jsonPath("$.catalogSync").value("lite"));

        mvc.perform(post("/api/v1/integrations/euvd/advisories/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(8)));

        mvc.perform(get("/api/v1/integrations/euvd/feeds")
                        .header("X-API-Key", "test-key")
                        .param("q", "euvd"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/integrations/euvd/feeds")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String id = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/integrations/euvd/feeds/" + id + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/euvd/advisories")
                        .header("X-API-Key", "test-key")
                        .param("severity", "CRITICAL"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/euvd/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wouldPull").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/euvd/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"limit\":10,\"bindApps\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pulled").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/euvd/cache/lookup")
                        .header("X-API-Key", "test-key")
                        .param("vulnId", "EUVD-2024-0003"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.found").value(true))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/euvd/cache/lookup")
                        .header("X-API-Key", "test-key")
                        .param("cve", "CVE-2021-44228"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.found").value(true));

        mvc.perform(get("/api/v1/integrations/euvd/feeds/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.feeds").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.advisories").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.pulled").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.localCache").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.catalogSync").value("lite"));
    }
}
