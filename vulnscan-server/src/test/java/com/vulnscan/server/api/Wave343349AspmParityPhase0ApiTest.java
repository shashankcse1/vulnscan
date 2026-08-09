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
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:wave343349;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave343349AspmParityPhase0ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void aspmPhase0Endpoints() throws Exception {
        mvc.perform(post("/api/v1/suppressions/expire-and-reopen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"reopenFindings\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.acceptedRiskExpiry.dryRun").value(true))
                .andExpect(jsonPath("$.acceptedRiskExpiry.wave").value(344));

        mvc.perform(post("/api/v1/findings/by-scope")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"branch\":\"main\",\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(345))
                .andExpect(jsonPath("$.count").value(0));

        mvc.perform(get("/api/v1/sboms/delta-alert/recent")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(347));

        mvc.perform(get("/api/v1/imports/parsers")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(10)))
                .andExpect(jsonPath("$.wave").value(348))
                .andExpect(jsonPath("$.parsers", hasSize(greaterThanOrEqualTo(10))));

        mvc.perform(post("/api/v1/findings/auto-resolve")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().is4xxClientError());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='FINDING_AUTO_RESOLVE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='ACCEPTED_RISK_EXPIRY_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='BRANCH_SCOPED_FINDINGS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='OPENVEX_AUTHOR_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SBOM_DELTA_ALERT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='IMPORT_PARSER_SPI_LITE')]", hasSize(1)));
    }
}
