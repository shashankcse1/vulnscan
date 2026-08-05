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
        "spring.datasource.url=jdbc:h2:mem:cra166;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicRiskClassApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncPublishAndPublicRiskClassFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/public-risk-classes/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicRiskClass.upserted").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.publicRiskClass.wave").value(166))
                .andExpect(jsonPath("$.publicRiskClass.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/public-risk-classes/publish")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicRiskClass.published").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.publicRiskClass.dryRun").value(false));

        mvc.perform(get("/api/v1/compliance/cra/public-risk-classes/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicRiskClass.published").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.publicRiskClass.wave").value(166));

        mvc.perform(get("/api/v1/public/cra/risk-classes"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicRiskClass.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.publicRiskClass.items[0].productRemoteId").value(notNullValue()))
                .andExpect(jsonPath("$.publicRiskClass.items[0].riskClass").value(notNullValue()))
                .andExpect(jsonPath("$.publicRiskClass.items[0].ceMarking").value(notNullValue()))
                .andExpect(jsonPath("$.publicRiskClass.items[0].publicToken").value(notNullValue()))
                .andExpect(jsonPath("$.publicRiskClass.wave").value(166));

        MvcResult listed = mvc.perform(get("/api/v1/public/cra/risk-classes"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode first = mapper.readTree(listed.getResponse().getContentAsString())
                .path("publicRiskClass").path("items").path(0);
        String remoteId = first.path("productRemoteId").asText();

        mvc.perform(get("/api/v1/public/cra/risk-classes/" + remoteId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicRiskClass.productRemoteId").value(remoteId))
                .andExpect(jsonPath("$.publicRiskClass.riskClass").value(notNullValue()))
                .andExpect(jsonPath("$.publicRiskClass.publicToken").value(notNullValue()))
                .andExpect(jsonPath("$.publicRiskClass.wave").value(166));
    }
}
