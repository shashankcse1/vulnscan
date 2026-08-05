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
        "spring.datasource.url=jdbc:h2:mem:csaf131;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CsafAdvisoryExportApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncGenerateExportPublishSummaryProviderMetadataFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/csaf/advisories/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.upserted").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.csafExport.mode").value("advisories-forceSeed"))
                .andExpect(jsonPath("$.csafExport.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/csaf/advisories/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"category\":\"CSAF_VEX\",\"cve\":\"CVE-2024-3094\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.generated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.csafExport.document.document.tracking.id").value(notNullValue()));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/csaf/advisories")
                        .header("X-API-Key", "test-key")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.count").value(greaterThanOrEqualTo(3)))
                .andReturn();
        String advisoryId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("csafExport").path("items").path(0).path("id").asText();

        mvc.perform(get("/api/v1/compliance/csaf/advisories/" + advisoryId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.document.document.tracking.id").value(notNullValue()))
                .andExpect(jsonPath("$.csafExport.document.vulnerabilities").isArray());

        mvc.perform(post("/api/v1/compliance/csaf/advisories/" + advisoryId + "/publish")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.dryRun").value(true))
                .andExpect(jsonPath("$.csafExport.wouldPublish").value(true));

        mvc.perform(get("/api/v1/compliance/csaf/advisories/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.total").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.csafExport.wave").value(131))
                .andExpect(jsonPath("$.csafExport.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/csaf/provider-metadata")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.publisher.name").value("VulnScan"))
                .andExpect(jsonPath("$.csafExport.provider_metadata_version").value("2.0"));

        mvc.perform(get("/.well-known/csaf/provider-metadata.json")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafExport.publisher.namespace").value("vulnscan"));
    }
}
