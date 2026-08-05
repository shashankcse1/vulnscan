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
        "spring.datasource.url=jdbc:h2:mem:mssp173;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class MsspEuScorecardCapsuleBridgeApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void generateSealLinkVerifyFlow() throws Exception {
        mvc.perform(get("/api/v1/mssp/eu-scorecard-capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.wave").value(173))
                .andExpect(jsonPath("$.msspEuCapsule.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/mssp/eu-scorecards/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/mssp/eu-scorecards/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.generated").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/mssp/eu-scorecard-capsules/seal")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.sealed").value(true))
                .andExpect(jsonPath("$.msspEuCapsule.payloadHash").value(notNullValue()))
                .andExpect(jsonPath("$.msspEuCapsule.link.scorecardId").value(notNullValue()))
                .andExpect(jsonPath("$.msspEuCapsule.link.capsuleId").value(notNullValue()))
                .andExpect(jsonPath("$.msspEuCapsule.link.status").value("LINKED"));

        mvc.perform(get("/api/v1/mssp/eu-scorecard-capsules/links")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/mssp/eu-scorecard-capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.linked").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspEuCapsule.wave").value(173));

        MvcResult links = mvc.perform(get("/api/v1/mssp/eu-scorecard-capsules/links")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode first = mapper.readTree(links.getResponse().getContentAsString())
                .path("msspEuCapsule").path("items").path(0);
        String capsuleId = first.path("capsuleId").asText();

        mvc.perform(post("/api/v1/compliance/capsules/verify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"capsuleId\":\"" + capsuleId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.valid").value(true));

        mvc.perform(post("/api/v1/mssp/eu-scorecard-capsules/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuCapsule.sealed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspEuCapsule.scorecardsEnsured").value(greaterThanOrEqualTo(1)));
    }
}
