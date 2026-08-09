package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:wave350356;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave350356SbomScaPhase1ApiTest {

    @Autowired MockMvc mvc;

    @Test
    void sbomScaPhase1Endpoints() throws Exception {
        mvc.perform(post("/api/v1/sboms/inventory")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"limit\":20}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bomInventory.wave").value(350));

        mvc.perform(post("/api/v1/compliance/vdr/export")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.vdrExport.wave").value(351))
                .andExpect(jsonPath("$.vdrExport.dryRun").value(true));

        mvc.perform(post("/api/v1/vex/csaf/export")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafVexExport.wave").value(352));

        mvc.perform(post("/api/v1/vex/csaf/import")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"dryRun":true,"document":{"document":{"category":"csaf_vex","title":"t"},
                                 "vulnerabilities":[{"cve":"CVE-2024-0001","product_status":{"known_not_affected":["p"]}}]}}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csafVexImport.wave").value(352))
                .andExpect(jsonPath("$.csafVexImport.statementCount").value(1));

        mvc.perform(post("/api/v1/sboms/hash-integrity/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"minCoveragePercent\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomHashIntegrity.wave").value(353));

        mvc.perform(post("/api/v1/compliance/eu/evidence-gap-gate/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"failOn\":[\"SBOM\",\"VEX\"],\"maxGaps\":999,\"dryRun\":true,\"maxStaleSboms\":999,\"minVexStatements\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euEvidenceGate.wave").value(530))
                .andExpect(jsonPath("$.euEvidenceGate.passed").value(true));

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='BOM_INVENTORY_SPDX_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='VDR_EXPORT_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='CSAF_VEX_IO_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='SBOM_HASH_INTEGRITY_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='COMPONENT_POLICY_CEL_LITE')]", hasSize(1)))
                .andExpect(jsonPath("$.gaps[?(@.code=='FINDING_BLAST_SBOM_VEX_GATE_LITE')]", hasSize(1)));
    }
}
