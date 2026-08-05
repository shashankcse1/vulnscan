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
        "spring.datasource.url=jdbc:h2:mem:airgap128;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapCatalogApplianceApiTest {

    @Autowired MockMvc mvc;

    @Test
    void manifestPlanSyncExportAndSummary() throws Exception {
        mvc.perform(get("/api/v1/integrations/airgap/manifest")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.appliance").value("air-gap-catalog-lite"))
                .andExpect(jsonPath("$.domainCount").value(greaterThanOrEqualTo(10)))
                .andExpect(jsonPath("$.domains[0].domain").value(notNullValue()));

        mvc.perform(post("/api/v1/integrations/airgap/bundle/plan")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"forceSeed\":true,\"domains\":[\"kubescape\",\"gitleaks\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.appliance").value("air-gap-catalog-lite"))
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.count").value(2));

        mvc.perform(post("/api/v1/integrations/airgap/bundle/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"domains\":[\"kubescape\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.succeeded").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.runId").value(notNullValue()));

        mvc.perform(post("/api/v1/integrations/airgap/bundle/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.exportedAt").value(notNullValue()))
                .andExpect(jsonPath("$.domains").isArray());

        mvc.perform(get("/api/v1/integrations/airgap/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ready").value(notNullValue()))
                .andExpect(jsonPath("$.missing").value(notNullValue()))
                .andExpect(jsonPath("$.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/airgap/runs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));
    }
}
