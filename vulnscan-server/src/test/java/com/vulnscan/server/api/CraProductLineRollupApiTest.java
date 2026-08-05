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

/** Wave 290 — CRA product-line Annex VII rollup lite. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:crapl290;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraProductLineRollupApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncListExportFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/product-lines/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craProductLines.linesTagged").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/cra/product-lines/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craProductLines.lineCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.craProductLines.wave").value(290));

        mvc.perform(get("/api/v1/compliance/cra/product-lines/DEMO-FAMILY/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.craProductLines.export.productLine").value("DEMO-FAMILY"))
                .andExpect(jsonPath("$.craProductLines.export.memberCount").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.craProductLines.export.members").value(notNullValue()));
    }
}
