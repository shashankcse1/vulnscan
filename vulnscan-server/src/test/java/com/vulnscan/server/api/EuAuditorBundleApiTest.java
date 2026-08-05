package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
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

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu164;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuAuditorBundleApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void generateSyncExportFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/bundles/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundle.wave").value(164))
                .andExpect(jsonPath("$.euBundle.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/bundles/generate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundle.id").value(notNullValue()))
                .andExpect(jsonPath("$.euBundle.status").value("READY"))
                .andExpect(jsonPath("$.euBundle.wave").value(164));

        mvc.perform(post("/api/v1/compliance/eu/bundles/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundle.bundlesCreated").value(greaterThanOrEqualTo(1)));

        MvcResult list = mvc.perform(get("/api/v1/compliance/eu/bundles")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundle.count").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String id = mapper.readTree(list.getResponse().getContentAsString())
                .path("euBundle").path("items").path(0).path("id").asText();

        mvc.perform(get("/api/v1/compliance/eu/bundles/" + id + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euBundle.status").value("EXPORTED"))
                .andExpect(jsonPath("$.euBundle.bundle.format").value("EU_AUDITOR_SNEAKERNET_BUNDLE"))
                .andExpect(jsonPath("$.euBundle.wave").value(164));
    }
}
