package com.vulnscan.server.api;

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
        "spring.datasource.url=jdbc:h2:mem:mssp154;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class MsspEuScorecardApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncGenerateListExportAndReadiness() throws Exception {
        mvc.perform(post("/api/v1/mssp/eu-scorecards/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.customersUpserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.msspEuScorecard.scorecardsSeeded").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.msspEuScorecard.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/mssp/eu-scorecards/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.generated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.msspEuScorecard.items[0].grade").value(notNullValue()))
                .andExpect(jsonPath("$.msspEuScorecard.items[0].scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/eu-scorecards")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspEuScorecard.wave").value(154));

        String scorecardId = extractScorecardId();

        mvc.perform(get("/api/v1/mssp/eu-scorecards/" + scorecardId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.status").value("READY"))
                .andExpect(jsonPath("$.msspEuScorecard.export.wave").value(154))
                .andExpect(jsonPath("$.msspEuScorecard.export.format").value("MSSP_EU_SCORECARD_EXPORT"))
                .andExpect(jsonPath("$.msspEuScorecard.export.scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/eu-scorecards/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.customersActive").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.msspEuScorecard.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.msspEuScorecard.wave").value(154))
                .andExpect(jsonPath("$.msspEuScorecard.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/eu-scorecards/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspEuScorecard.customers").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.msspEuScorecard.scorecardsReady").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.msspEuScorecard.wave").value(154));
    }

    private String extractScorecardId() throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/mssp/eu-scorecards?status=READY")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String body = listed.getResponse().getContentAsString();
        int idx = body.indexOf("\"id\":\"");
        if (idx < 0) throw new IllegalStateException("scorecard id not found");
        int start = idx + 6;
        int end = body.indexOf('"', start);
        return body.substring(start, end);
    }
}
