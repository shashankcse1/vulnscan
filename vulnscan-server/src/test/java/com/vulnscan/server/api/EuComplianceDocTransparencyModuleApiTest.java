package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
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
        "spring.datasource.url=jdbc:h2:mem:eu158;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuComplianceDocTransparencyModuleApiTest {

    @Autowired MockMvc mvc;

    @Test
    void readinessIncludesDocAndPublicTransparencyModules() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/public-index/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/compliance/cra/docs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/compliance/eu/modules")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.count").value(greaterThanOrEqualTo(9)))
                .andExpect(jsonPath("$.euCompliance.items[?(@.code=='DOC')].scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.items[?(@.code=='PUBLIC_TRANSPARENCY')].scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.docScore").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.publicTransparencyScore").value(notNullValue()))
                .andExpect(jsonPath("$.euCompliance.modulesCounted").value(greaterThanOrEqualTo(9)));
    }
}
