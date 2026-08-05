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
        "spring.datasource.url=jdbc:h2:mem:cra146;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraDeclarationOfConformityApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncGenerateSignExportReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/docs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.docsUpserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doc.wave").value(146))
                .andExpect(jsonPath("$.doc.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/docs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.docs").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doc.wave").value(146));

        mvc.perform(post("/api/v1/compliance/cra/docs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.generated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doc.items[0].manufacturerName").value(notNullValue()))
                .andExpect(jsonPath("$.doc.items[0].status").value("READY"));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/cra/docs")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.count").value(greaterThanOrEqualTo(3)))
                .andReturn();
        String docId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("doc").path("items").path(0).path("id").asText();

        mvc.perform(get("/api/v1/compliance/cra/docs/" + docId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.document").exists())
                .andExpect(jsonPath("$.doc.document.essentialRequirements").isArray())
                .andExpect(jsonPath("$.doc.document.standardsApplied").isArray())
                .andExpect(jsonPath("$.doc.document.manufacturerIdentity").exists())
                .andExpect(jsonPath("$.doc.document.productIdentification").exists())
                .andExpect(jsonPath("$.doc.document.conformityStatement").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/docs/" + docId + "/sign")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"signatoryName\":\"Jane Doe\",\"signatoryRole\":\"CEO\",\"place\":\"Berlin\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.status").value("SIGNED"))
                .andExpect(jsonPath("$.doc.signatoryName").value("Jane Doe"))
                .andExpect(jsonPath("$.doc.signedAt").value(notNullValue()))
                .andExpect(jsonPath("$.doc.wave").value(146));

        mvc.perform(get("/api/v1/compliance/cra/docs/" + docId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.export").exists())
                .andExpect(jsonPath("$.doc.export.essentialRequirements").isArray())
                .andExpect(jsonPath("$.doc.export.standardsApplied").isArray())
                .andExpect(jsonPath("$.doc.export.signatory").exists())
                .andExpect(jsonPath("$.doc.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/docs/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.scorePercent").value(greaterThanOrEqualTo(0.0)))
                .andExpect(jsonPath("$.doc.docs").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doc.signed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.doc.wave").value(146))
                .andExpect(jsonPath("$.doc.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/docs/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doc.docsGenerated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doc.readiness.scorePercent").value(greaterThanOrEqualTo(0.0)));
    }
}
