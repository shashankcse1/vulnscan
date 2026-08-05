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
        "spring.datasource.url=jdbc:h2:mem:csaf169;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CsafPublicAdvisoryIndexApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncAdminAndPublicAdvisoryFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/csaf/public-index/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafPublicIndex.published").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.csafPublicIndex.wave").value(169))
                .andExpect(jsonPath("$.csafPublicIndex.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/csaf/public-index/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafPublicIndex.published").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.csafPublicIndex.wave").value(169));

        mvc.perform(get("/api/v1/public/cra/advisories"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicAdvisory.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.publicAdvisory.items[0].remoteId").value(notNullValue()))
                .andExpect(jsonPath("$.publicAdvisory.items[0].title").value(notNullValue()))
                .andExpect(jsonPath("$.publicAdvisory.wave").value(169));

        MvcResult listed = mvc.perform(get("/api/v1/public/cra/advisories"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode first = mapper.readTree(listed.getResponse().getContentAsString())
                .path("publicAdvisory").path("items").path(0);
        String remoteId = first.path("remoteId").asText();

        mvc.perform(get("/api/v1/public/cra/advisories/" + remoteId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicAdvisory.remoteId").value(remoteId))
                .andExpect(jsonPath("$.publicAdvisory.title").value(notNullValue()))
                .andExpect(jsonPath("$.publicAdvisory.wave").value(169));
    }
}
