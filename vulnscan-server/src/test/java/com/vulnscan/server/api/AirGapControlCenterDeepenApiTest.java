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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave 190 — air-gap control center contract: freshness, dark-site plan and signed export stay
 * wired together behind the same appliance surface the Settings page drives.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:airgap190;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.airgap.warehouse-dir=${java.io.tmpdir}/vulnscan-airgap-deepen-test",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapControlCenterDeepenApiTest {

    @Autowired MockMvc mvc;

    @Test
    void freshnessDarkSitePlanAndSignedExportShareOneApplianceView() throws Exception {
        mvc.perform(post("/api/v1/integrations/airgap/bundle/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"domains\":[\"kubescape\",\"gitleaks\"]}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/integrations/airgap/freshness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.appliance").value("air-gap-catalog-lite"))
                .andExpect(jsonPath("$.wave").value(187))
                .andExpect(jsonPath("$.domainCount").value(greaterThanOrEqualTo(10)))
                .andExpect(jsonPath("$.freshCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.domains[0].freshnessStatus").value(notNullValue()))
                .andExpect(jsonPath("$.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/airgap/dark-site/plan")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.appliance").value("air-gap-dark-site-lite"))
                .andExpect(jsonPath("$.wave").value(188))
                .andExpect(jsonPath("$.steps[?(@.id == 'freshness-sla')].id").value(hasItem("freshness-sla")))
                .andExpect(jsonPath("$.runbook").value("docs/airgap-dark-site.md"));

        mvc.perform(post("/api/v1/integrations/airgap/bundle/export-signed")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(186))
                .andExpect(jsonPath("$.algorithm").value("ED25519"))
                .andExpect(jsonPath("$.manifestHash").value(notNullValue()))
                .andExpect(jsonPath("$.signature").value(notNullValue()))
                .andExpect(jsonPath("$.domainCount").value(greaterThanOrEqualTo(10)))
                .andExpect(jsonPath("$.manifest.domains").isArray());

        mvc.perform(get("/api/v1/integrations/airgap/bundle/signed")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items[0].manifestHash").value(notNullValue()))
                .andExpect(jsonPath("$.items[0].algorithm").value("ED25519"));
    }
}
