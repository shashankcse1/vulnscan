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
        "spring.datasource.url=jdbc:h2:mem:cra141;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraTechnicalDossierApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncGenerateExportReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/dossiers/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.dossiersUpserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.dossier.wave").value(141))
                .andExpect(jsonPath("$.dossier.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/dossiers/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.dossiers").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.dossier.wave").value(141));

        mvc.perform(post("/api/v1/compliance/cra/dossiers/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.generated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.dossier.items[0].completenessPercent").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.dossier.items[0].sectionCount").value(6));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/cra/dossiers")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.count").value(greaterThanOrEqualTo(3)))
                .andReturn();
        String dossierId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("dossier").path("items").path(0).path("id").asText();

        mvc.perform(get("/api/v1/compliance/cra/dossiers/" + dossierId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.sections").isArray())
                .andExpect(jsonPath("$.dossier.sections.length()").value(6))
                .andExpect(jsonPath("$.dossier.sectionCount").value(6));

        mvc.perform(get("/api/v1/compliance/cra/dossiers/" + dossierId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.export").exists())
                .andExpect(jsonPath("$.dossier.export.sections").isArray())
                .andExpect(jsonPath("$.dossier.export.completenessPercent").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.dossier.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/dossiers/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.scorePercent").value(greaterThanOrEqualTo(0.0)))
                .andExpect(jsonPath("$.dossier.dossiers").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.dossier.sectionsTotal").value(greaterThanOrEqualTo(18)))
                .andExpect(jsonPath("$.dossier.wave").value(141))
                .andExpect(jsonPath("$.dossier.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/dossiers/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dossier.dossiersGenerated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.dossier.readiness.scorePercent").value(greaterThanOrEqualTo(0.0)));
    }
}
