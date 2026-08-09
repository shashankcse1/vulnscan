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
        "spring.datasource.url=jdbc:h2:mem:wave357363;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave357363SbomScaPhase1bApiTest {

    @Autowired MockMvc mvc;

    @Test
    void sbomScaPhase1bEndpoints() throws Exception {
        mvc.perform(get("/api/v1/licenses/groups")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.licenseGroups.wave").value(357))
                .andExpect(jsonPath("$.licenseGroups.count").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/licenses/groups/classify")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.licenseGroupsClassify.wave").value(357));

        mvc.perform(post("/api/v1/sboms/convert")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"dryRun":true,"direction":"cdx-to-spdx",
                                 "content":"{\\"bomFormat\\":\\"CycloneDX\\",\\"specVersion\\":\\"1.5\\",\\"components\\":[{\\"name\\":\\"demo\\",\\"version\\":\\"1.0\\"}]}"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomConvert.wave").value(358))
                .andExpect(jsonPath("$.sbomConvert.targetFormat").value("SPDX"));

        mvc.perform(post("/api/v1/sboms/freshness-slo/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"minFreshnessPercent\":0,\"maxStale\":999}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomFreshnessSlo.wave").value(359));

        mvc.perform(post("/api/v1/findings/multi-feed-provenance")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"minEngines\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.multiFeedProvenance.wave").value(360));

        mvc.perform(post("/api/v1/sboms/explore")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomExplorer.wave").value(361));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"LICENSE\"],\"maxGaps\":999,\"dryRun\":true,\"maxDeniedLicenses\":999}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true));

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='LICENSE_GROUPS_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SPDX_CDX_CONVERT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SBOM_FRESHNESS_SLO_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='MULTI_FEED_PROVENANCE_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SBOM_EXPLORER_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='EU_GATE_LICENSE_LITE')]", hasSize(1)));
    }
}
