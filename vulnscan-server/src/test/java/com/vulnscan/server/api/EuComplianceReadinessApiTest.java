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
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu135;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceReadinessApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncPullMappedReadinessSnapshotExportFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.mode").value("eu-forceSeed"))
                .andExpect(jsonPath("$.euCompliance.modulesSynced").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":false,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.readiness.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.readiness.grade").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.readiness.modules").isArray());

        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.grade").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.modules").isArray())
                .andExpect(jsonPath("$.euCompliance.modules", hasSize(greaterThanOrEqualTo(5))))
                .andExpect(jsonPath("$.euCompliance.scoringFormula").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/modules")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.count").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.euCompliance.items[0].code").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.items[0].status").value(notNullValue()));

        MvcResult snap = mvc.perform(post("/api/v1/compliance/eu/snapshot")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.persisted").value(true))
                .andExpect(jsonPath("$.euCompliance.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.grade").value(notNullValue()))
                .andReturn();
        String snapId = mapper.readTree(snap.getResponse().getContentAsString())
                .path("euCompliance").path("id").asText();

        mvc.perform(get("/api/v1/compliance/eu/snapshots")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/snapshots/" + snapId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.id").value(snapId))
                .andExpect(jsonPath("$.euCompliance.source").value("LIVE"));

        mvc.perform(get("/api/v1/compliance/eu/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.status").value("READY"))
                .andExpect(jsonPath("$.euCompliance.export.modules").isArray())
                .andExpect(jsonPath("$.euCompliance.export.recommendations").isArray())
                .andExpect(jsonPath("$.euCompliance.export.gapCount").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.snapshots").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euCompliance.latestSnapshot").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.modulesTotal").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.euCompliance.cue").value(notNullValue()));
    }
}
