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

/** Waves 204–207 — proof history, threshold gate, capsule seal, grade-drop alerts. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu204_208;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuLeadershipProofOpsApiTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired MockMvc mvc;

    @Test
    void proofOpsContract() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/proof")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(246));

        mvc.perform(post("/api/v1/compliance/eu/proof/snapshot")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"roleCue\":\"lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(204))
                .andExpect(jsonPath("$.euProof.snapshot.id").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.snapshot.grade").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/proof/history")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(204))
                .andExpect(jsonPath("$.euProof.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/proof/gate?role=manufacturer")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(239))
                .andExpect(jsonPath("$.euProof.role").value("manufacturer"))
                .andExpect(jsonPath("$.euProof.pass").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.checks").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.thresholds.minGrade").value("C"))
                .andExpect(jsonPath("$.euProof.thresholds.requireAcceptanceFresh").value(true))
                .andExpect(jsonPath("$.euProof.live.acceptanceOpen").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/proof/alerts/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"role\":\"manufacturer\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(207))
                .andExpect(jsonPath("$.euProof.evaluated").value(true))
                .andExpect(jsonPath("$.euProof.alertsCreated").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/proof/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.open").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euProof.gradeDrop").value(greaterThanOrEqualTo(1)));

        MvcResult alertList = mvc.perform(get("/api/v1/compliance/eu/proof/alerts?status=OPEN")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.count").value(greaterThanOrEqualTo(1)))
                .andReturn();
        JsonNode first = MAPPER.readTree(alertList.getResponse().getContentAsString())
                .path("euProof").path("items").path(0);
        String alertId = first.path("id").asText();

        mvc.perform(post("/api/v1/compliance/eu/proof/alerts/" + alertId + "/ack")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"ACKED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.status").value("ACKED"));

        mvc.perform(post("/api/v1/compliance/eu/proof/alerts/digest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(207))
                .andExpect(jsonPath("$.euProof.digest.kind").value("eu-leadership-proof-alerts"));

        mvc.perform(post("/api/v1/compliance/eu/proof/capsules/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSnapshot\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(206))
                .andExpect(jsonPath("$.euProof.sealed").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/proof/capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.linked").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/proof/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.snapshotCount").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.euProof.opsWave").value(246));
    }
}
