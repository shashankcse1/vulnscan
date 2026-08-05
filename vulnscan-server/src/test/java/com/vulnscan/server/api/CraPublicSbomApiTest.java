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
        "spring.datasource.url=jdbc:h2:mem:cra143;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicSbomApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncPublishAndPublicSbomFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/public-sboms/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.upserted").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicSbom.wave").value(143))
                .andExpect(jsonPath("$.publicSbom.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/public-sboms/publish")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.published").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicSbom.dryRun").value(false));

        mvc.perform(get("/api/v1/compliance/cra/public-sboms/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.published").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicSbom.totalComponents").value(greaterThanOrEqualTo(10)))
                .andExpect(jsonPath("$.publicSbom.wave").value(143));

        mvc.perform(get("/api/v1/public/cra/sboms"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.count").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicSbom.items[0].productRemoteId").value(notNullValue()))
                .andExpect(jsonPath("$.publicSbom.items[0].format").value(notNullValue()))
                .andExpect(jsonPath("$.publicSbom.items[0].componentCount").value(greaterThanOrEqualTo(5)));

        MvcResult listed = mvc.perform(get("/api/v1/public/cra/sboms"))
                .andExpect(status().isOk())
                .andReturn();
        String remoteId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("publicSbom").path("items").path(0).path("productRemoteId").asText();

        mvc.perform(get("/api/v1/public/cra/sboms/" + remoteId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.productRemoteId").value(remoteId))
                .andExpect(jsonPath("$.publicSbom.document").exists())
                .andExpect(jsonPath("$.publicSbom.componentCount").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.publicSbom.wave").value(143));

        mvc.perform(get("/api/v1/public/cra/sboms/vulnscan-server"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.format").value("CYCLONEDX"))
                .andExpect(jsonPath("$.publicSbom.document.bomFormat").value("CycloneDX"));

        mvc.perform(get("/api/v1/public/cra/sboms/edge-gateway-fw"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicSbom.format").value("SPDX"))
                .andExpect(jsonPath("$.publicSbom.document.spdxVersion").value(containsString("SPDX")));
    }
}
