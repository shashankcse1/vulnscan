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

/** Wave 292 — NIS2 entity × Art.21 coverage board lite. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:nis2cov292;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Nis2EntityMeasuresCoverageApiTest {

    @Autowired MockMvc mvc;

    @Test
    void evaluateExportFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/nis2/entities/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/compliance/nis2/art21/measures/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/compliance/nis2/art21/coverage/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EntityMeasuresCoverage.entities").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2EntityMeasuresCoverage.wave").value(292));

        mvc.perform(post("/api/v1/compliance/nis2/art21/coverage/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EntityMeasuresCoverage.matrix").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/nis2/art21/coverage/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EntityMeasuresCoverage.export.format")
                        .value("NIS2_ENTITY_MEASURES_COVERAGE_EXPORT"));
    }
}
