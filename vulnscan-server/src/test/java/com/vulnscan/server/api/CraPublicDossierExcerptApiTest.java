package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cra149;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicDossierExcerptApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncPublishAndPublicDossierExcerptFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/public-dossiers/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.upserted").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.publicDossierExcerpt.wave").value(149))
                .andExpect(jsonPath("$.publicDossierExcerpt.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/public-dossiers/publish")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.published").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.publicDossierExcerpt.dryRun").value(false));

        mvc.perform(get("/api/v1/compliance/cra/public-dossiers/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.published").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.publicDossierExcerpt.productsWithExcerpts").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicDossierExcerpt.wave").value(149));

        mvc.perform(get("/api/v1/public/cra/dossiers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.count").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicDossierExcerpt.items[0].productRemoteId").value(notNullValue()))
                .andExpect(jsonPath("$.publicDossierExcerpt.items[0].excerptCount").value(greaterThanOrEqualTo(3)));

        MvcResult listed = mvc.perform(get("/api/v1/public/cra/dossiers"))
                .andExpect(status().isOk())
                .andReturn();
        String remoteId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("publicDossierExcerpt").path("items").path(0).path("productRemoteId").asText();

        mvc.perform(get("/api/v1/public/cra/dossiers/" + remoteId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.productRemoteId").value(remoteId))
                .andExpect(jsonPath("$.publicDossierExcerpt.sections").isArray())
                .andExpect(jsonPath("$.publicDossierExcerpt.sections[0].sectionCode").value(notNullValue()))
                .andExpect(jsonPath("$.publicDossierExcerpt.sections[0].status").value(notNullValue()))
                .andExpect(jsonPath("$.publicDossierExcerpt.sections[0].excerpt.redacted").value(true))
                .andExpect(jsonPath("$.publicDossierExcerpt.wave").value(149));

        mvc.perform(get("/api/v1/public/cra/dossiers/vulnscan-server"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.excerptCount").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicDossierExcerpt.sections[?(@.sectionCode=='SUPPORT')].title")
                        .value(notNullValue()))
                .andExpect(jsonPath("$.publicDossierExcerpt.sections[?(@.sectionCode=='VULN_HANDLING')].title")
                        .value(hasItem(containsString("Vulnerability"))));

        mvc.perform(get("/api/v1/public/cra/dossiers/edge-gateway-fw"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDossierExcerpt.excerptCount").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicDossierExcerpt.sections[?(@.sectionCode=='CONFORMITY')].status")
                        .value(notNullValue()));
    }
}
