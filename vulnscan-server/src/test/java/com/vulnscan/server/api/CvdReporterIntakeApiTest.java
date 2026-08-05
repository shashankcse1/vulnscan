package com.vulnscan.server.api;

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
        "spring.datasource.url=jdbc:h2:mem:cvd144;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CvdReporterIntakeApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void metaPublicReportDryRunLiveAndAdminListFlow() throws Exception {
        mvc.perform(get("/api/v1/public/cra/report/meta"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.allowedSeverities").isArray())
                .andExpect(jsonPath("$.intake.policyLink").value("/api/v1/public/cra/disclosure-policy"))
                .andExpect(jsonPath("$.intake.wave").value(144))
                .andExpect(jsonPath("$.intake.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/public/cra/report")
                        .contentType("application/json")
                        .content("{\"title\":\"Lab XSS in portal\",\"description\":\"Reflected XSS\"," +
                                "\"severity\":\"HIGH\",\"reporterEmail\":\"reporter@example.invalid\"," +
                                "\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.dryRun").value(true))
                .andExpect(jsonPath("$.intake.wouldCreate").value(true))
                .andExpect(jsonPath("$.intake.wouldIssueTrackingToken").value(true))
                .andExpect(jsonPath("$.intake.submission.title").value("Lab XSS in portal"));

        MvcResult liveResult = mvc.perform(post("/api/v1/public/cra/report")
                        .contentType("application/json")
                        .content("{\"title\":\"Live intake — buffer over-read\"," +
                                "\"description\":\"Heap corruption in parser\"," +
                                "\"cve\":\"CVE-2024-LAB-144\",\"severity\":\"CRITICAL\"," +
                                "\"reporterEmail\":\"live@example.invalid\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.created").value(true))
                .andExpect(jsonPath("$.intake.trackingToken").value(notNullValue()))
                .andExpect(jsonPath("$.intake.caseId").value(notNullValue()))
                .andExpect(jsonPath("$.intake.status").value("RECEIVED"))
                .andExpect(jsonPath("$.intake.submission.reporterEmailHash").value(notNullValue()))
                .andReturn();

        String trackingToken = mapper.readTree(liveResult.getResponse().getContentAsString())
                .path("intake").path("trackingToken").asText();

        mvc.perform(get("/api/v1/public/cra/report/status")
                        .param("token", trackingToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.status").value("RECEIVED"))
                .andExpect(jsonPath("$.intake.remoteId").value(notNullValue()))
                .andExpect(jsonPath("$.intake.acknowledgeHours").value(notNullValue()))
                .andExpect(jsonPath("$.intake.wave").value(280));

        mvc.perform(get("/api/v1/public/cra/report/status")
                        .param("token", "bad-token-not-found"))
                .andExpect(status().isNotFound());

        mvc.perform(get("/api/v1/compliance/cvd/intake")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.intake.items[0].title").value(notNullValue()))
                .andExpect(jsonPath("$.intake.wave").value(144));

        mvc.perform(post("/api/v1/compliance/cvd/intake/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.upserted").value(greaterThanOrEqualTo(3)));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/cvd/intake?status=RECEIVED")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String submissionId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("intake").path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/cvd/intake/" + submissionId + "/accept")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.accepted").value(true))
                .andExpect(jsonPath("$.intake.caseId").value(notNullValue()));
    }
}
