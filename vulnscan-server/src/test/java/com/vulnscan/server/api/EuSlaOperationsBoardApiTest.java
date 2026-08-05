package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu168;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuSlaOperationsBoardApiTest {

    @Autowired MockMvc mvc;

    @Test
    void refreshSummaryOpenCountsReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/sla-board/refresh")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaBoard.wave").value(168))
                .andExpect(jsonPath("$.euSlaBoard.scoreCue").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.openCounts").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.snapshotId").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.dryRun").value(false))
                .andExpect(jsonPath("$.euSlaBoard.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaBoard.snapshots").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaBoard.latestScoreCue").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.latestOpenCounts.cvdOpen").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.latestOpenCounts.nis2Open").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.latestOpenCounts.euAlertsOpen").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.wave").value(168));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaBoard.scoreCue").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.openCounts").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.gaps").isArray())
                .andExpect(jsonPath("$.euSlaBoard.gapCount").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.wave").value(168))
                .andExpect(jsonPath("$.euSlaBoard.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/sla-board")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaBoard.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaBoard.items[0].scoreCue").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaBoard.items[0].openCounts").value(notNullValue()));
    }
}
