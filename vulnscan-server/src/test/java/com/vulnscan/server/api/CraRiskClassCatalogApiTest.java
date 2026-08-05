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
        "spring.datasource.url=jdbc:h2:mem:cra161;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraRiskClassCatalogApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncClassifyReadinessFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/cra/risk-classes/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.wave").value(161))
                .andExpect(jsonPath("$.craRiskClass.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/risk-classes/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.craRiskClass.classified").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.craRiskClass.wave").value(161));

        MvcResult list = mvc.perform(get("/api/v1/compliance/cra/risk-classes")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.count").value(greaterThanOrEqualTo(1)))
                .andReturn();
        JsonNode first = mapper.readTree(list.getResponse().getContentAsString())
                .path("craRiskClass").path("items").path(0);
        String id = first.path("id").asText();

        mvc.perform(post("/api/v1/compliance/cra/risk-classes/" + id + "/classify")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"riskClass\":\"CRITICAL\",\"ceMarking\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.row.riskClass").value("CRITICAL"))
                .andExpect(jsonPath("$.craRiskClass.row.status").value("ACTIVE"));

        mvc.perform(get("/api/v1/compliance/cra/risk-classes/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.active").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.craRiskClass.critical").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craRiskClass.wave").value(161));

        mvc.perform(post("/api/v1/compliance/cra/risk-classes/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craRiskClass.sync.upserted").value(greaterThanOrEqualTo(3)));
    }
}
