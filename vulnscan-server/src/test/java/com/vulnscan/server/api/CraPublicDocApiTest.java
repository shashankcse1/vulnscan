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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cra151;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicDocApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncPublishAndPublicDocFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/public-docs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.upserted").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicDoc.wave").value(151))
                .andExpect(jsonPath("$.publicDoc.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/public-docs/publish")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.published").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicDoc.dryRun").value(false));

        mvc.perform(get("/api/v1/compliance/cra/public-docs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.published").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicDoc.wave").value(151));

        mvc.perform(get("/api/v1/public/cra/docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.count").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicDoc.items[0].productRemoteId").value(notNullValue()))
                .andExpect(jsonPath("$.publicDoc.items[0].manufacturerName").value(notNullValue()))
                .andExpect(jsonPath("$.publicDoc.items[0].productName").value(notNullValue()));

        MvcResult listed = mvc.perform(get("/api/v1/public/cra/docs"))
                .andExpect(status().isOk())
                .andReturn();
        String remoteId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("publicDoc").path("items").path(0).path("productRemoteId").asText();

        mvc.perform(get("/api/v1/public/cra/docs/" + remoteId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.productRemoteId").value(remoteId))
                .andExpect(jsonPath("$.publicDoc.document").exists())
                .andExpect(jsonPath("$.publicDoc.document.status").value("SIGNED"))
                .andExpect(jsonPath("$.publicDoc.document.signatory").exists())
                .andExpect(jsonPath("$.publicDoc.wave").value(151));

        mvc.perform(get("/api/v1/public/cra/docs/vulnscan-server"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.productRemoteId").value("vulnscan-server"))
                .andExpect(jsonPath("$.publicDoc.document.conformityStatement").value(containsString("conformity")))
                .andExpect(jsonPath("$.publicDoc.document.standardsApplied").isArray());

        mvc.perform(get("/api/v1/public/cra/docs/edge-gateway-fw"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDoc.productRemoteId").value("edge-gateway-fw"))
                .andExpect(jsonPath("$.publicDoc.document.framework").value(containsString("Declaration of Conformity")));
    }
}
