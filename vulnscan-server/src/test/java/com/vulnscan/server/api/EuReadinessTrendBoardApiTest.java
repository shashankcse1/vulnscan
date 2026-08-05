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
        "spring.datasource.url=jdbc:h2:mem:eu174;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuReadinessTrendBoardApiTest {

    @Autowired MockMvc mvc;

    @Test
    void refreshSummaryExportReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/trends/refresh")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.wave").value(174))
                .andExpect(jsonPath("$.euTrends.refreshed").value(true))
                .andExpect(jsonPath("$.euTrends.points").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrends.gradeSeries").isArray())
                .andExpect(jsonPath("$.euTrends.scoreSeries").isArray())
                .andExpect(jsonPath("$.euTrends.trendSnapshotId").value(notNullValue()))
                .andExpect(jsonPath("$.euTrends.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/trends/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.trendSnapshots").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrends.gradeSeries").isArray())
                .andExpect(jsonPath("$.euTrends.wave").value(174));

        mvc.perform(get("/api/v1/compliance/eu/trends/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.canRefresh").value(true))
                .andExpect(jsonPath("$.euTrends.wave").value(174));

        mvc.perform(get("/api/v1/compliance/eu/trends/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.export.kind").value("eu-readiness-trend-export"))
                .andExpect(jsonPath("$.euTrends.export.gradeSeries").isArray());

        mvc.perform(get("/api/v1/compliance/eu/trends")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euTrends.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euTrends.items[0].gradeSeries").isArray());
    }
}
