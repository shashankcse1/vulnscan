package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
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
        "spring.datasource.url=jdbc:h2:mem:eu148;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuAlertCapsuleBridgeApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void evaluateSealLinkVerifyFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/alert-capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertCapsule.wave").value(148))
                .andExpect(jsonPath("$.alertCapsule.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/alerts/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeedSnapshots\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euAlerts.alertsCreated").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/alert-capsules/seal")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertCapsule.sealed").value(true))
                .andExpect(jsonPath("$.alertCapsule.payloadHash").value(notNullValue()))
                .andExpect(jsonPath("$.alertCapsule.link.alertId").value(notNullValue()))
                .andExpect(jsonPath("$.alertCapsule.link.capsuleId").value(notNullValue()))
                .andExpect(jsonPath("$.alertCapsule.link.status").value("LINKED"));

        mvc.perform(get("/api/v1/compliance/eu/alert-capsules/links")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertCapsule.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/alert-capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertCapsule.linked").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.alertCapsule.wave").value(148));

        MvcResult links = mvc.perform(get("/api/v1/compliance/eu/alert-capsules/links")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode first = mapper.readTree(links.getResponse().getContentAsString())
                .path("alertCapsule").path("items").path(0);
        String capsuleId = first.path("capsuleId").asText();

        mvc.perform(post("/api/v1/compliance/capsules/verify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"capsuleId\":\"" + capsuleId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.valid").value(true));

        mvc.perform(post("/api/v1/compliance/eu/alert-capsules/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertCapsule.sealed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.alertCapsule.alertsCreated").value(greaterThanOrEqualTo(1)));
    }
}
