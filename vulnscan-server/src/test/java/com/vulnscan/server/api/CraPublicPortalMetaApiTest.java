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
        "spring.datasource.url=jdbc:h2:mem:cra172;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicPortalMetaApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncAdminAndAnonymousPortalFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/portal/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicPortal.counts.products").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicPortal.links.portal").value("/api/v1/public/cra/portal"))
                .andExpect(jsonPath("$.publicPortal.links.reportMeta").value("/api/v1/public/cra/report/meta"))
                .andExpect(jsonPath("$.publicPortal.wave").value(172))
                .andExpect(jsonPath("$.publicPortal.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/portal/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicPortal.counts.products").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicPortal.links.sboms").value("/api/v1/public/cra/sboms"))
                .andExpect(jsonPath("$.publicPortal.wave").value(172));

        mvc.perform(get("/api/v1/public/cra/portal"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicPortal.org.name").value(notNullValue()))
                .andExpect(jsonPath("$.publicPortal.counts.products").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicPortal.links.docs").value("/api/v1/public/cra/docs"))
                .andExpect(jsonPath("$.publicPortal.links.reportMeta").value("/api/v1/public/cra/report/meta"))
                .andExpect(jsonPath("$.publicPortal.sbomFreshness").value(notNullValue()))
                .andExpect(jsonPath("$.publicPortal.sbomAgeHours").exists())
                .andExpect(jsonPath("$.publicPortal.sbomRecommendRescan").exists())
                .andExpect(jsonPath("$.publicPortal.wave").value(287));
    }
}
