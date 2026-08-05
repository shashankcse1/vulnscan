package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 188 — dark-site readiness plan and executed validation checks. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:airgap188;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.airgap.warehouse-dir=${java.io.tmpdir}/vulnscan-airgap-darksite-test",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapDarkSiteApiTest {

    @Autowired MockMvc mvc;

    @Test
    void planListsLiveStepsAndValidateExecutesThem() throws Exception {
        mvc.perform(get("/api/v1/integrations/airgap/dark-site/plan")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(188))
                .andExpect(jsonPath("$.steps").isArray())
                .andExpect(jsonPath("$.stepCount").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.steps[?(@.id == 'signing-key')].ready").value(hasItem(true)))
                .andExpect(jsonPath("$.steps[?(@.id == 'warehouse-dir')].id").value(hasItem("warehouse-dir")));

        mvc.perform(post("/api/v1/integrations/airgap/bundle/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"domains\":[\"kubescape\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.succeeded").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/airgap/dark-site/plan")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.steps[?(@.id == 'catalog-appliance')].ready").value(hasItem(true)))
                .andExpect(jsonPath("$.readyCount").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/integrations/airgap/dark-site/validate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(188))
                .andExpect(jsonPath("$.stepResults").isArray())
                .andExpect(jsonPath("$.passed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.stepResults[?(@.ok == true)].id").value(hasItem("signing-key")))
                .andExpect(jsonPath("$.stepResults[?(@.id == 'warehouse-dir')].ok").value(hasItem(true)))
                .andExpect(jsonPath("$.overallPass").value(true));
    }
}
