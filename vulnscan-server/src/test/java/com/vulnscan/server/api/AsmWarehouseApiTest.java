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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:asm89;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AsmWarehouseApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncSummaryAssetsRollupsExportAndRetention() throws Exception {
        mvc.perform(post("/api/v1/cnapp/asm/warehouse/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/cnapp/asm/warehouse/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assets").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.public").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/asm/warehouse/assets")
                        .header("X-API-Key", "test-key")
                        .param("q", "edge")
                        .param("publicOnly", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/asm/warehouse/rollups")
                        .header("X-API-Key", "test-key")
                        .param("by", "provider"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/asm/warehouse/rollups")
                        .header("X-API-Key", "test-key")
                        .param("by", "tag"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").value(notNullValue()));

        mvc.perform(get("/api/v1/cnapp/asm/warehouse/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csv").value(notNullValue()))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));

        mvc.perform(put("/api/v1/cnapp/asm/warehouse/retention-policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"retentionDays\":180,\"enabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retentionDays").value(180));

        mvc.perform(get("/api/v1/cnapp/asm/warehouse/retention-policy")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retentionDays").value(180));

        mvc.perform(post("/api/v1/cnapp/asm/warehouse/retention-policy/execute")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true));
    }
}
