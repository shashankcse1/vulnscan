package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cra178;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicPortalTrendCueApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncThenPublicPortalHasTrendFields() throws Exception {
        mvc.perform(get("/api/v1/compliance/cra/portal/trends/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.portalTrendCue.wave").value(178))
                .andExpect(jsonPath("$.portalTrendCue.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/portal/trends/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.portalTrendCue.synced").value(true))
                .andExpect(jsonPath("$.portalTrendCue.trendDirection").value(notNullValue()))
                .andExpect(jsonPath("$.portalTrendCue.wave").value(178));

        mvc.perform(get("/api/v1/compliance/cra/portal/trends/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.portalTrendCue.cuesTotal").value(1))
                .andExpect(jsonPath("$.portalTrendCue.wave").value(178));

        // Ensure the admin public-portal sync (Wave 172) has run so the anonymous portal is enabled
        mvc.perform(post("/api/v1/compliance/cra/portal/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/public/cra/portal"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicPortal.trendDirection").value(notNullValue()))
                .andExpect(jsonPath("$.publicPortal.scoreDelta").value(notNullValue()))
                .andExpect(jsonPath("$.publicPortal.sparklinePoints").isArray())
                .andExpect(jsonPath("$.publicPortal.wave").value(172));
    }
}
