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
        "spring.datasource.url=jdbc:h2:mem:wave1303;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Wave1303EnhancementBatchEnhanceAllApiTest {

    @Autowired MockMvc mvc;

    @Test
    void batchEnhanceAllCovers8000InBatches() throws Exception {
        mvc.perform(post("/api/v1/enhancements/batch/status")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementBatchStatus.wave").value(1303))
                .andExpect(jsonPath("$.enhancementBatchStatus.catalogCount").value(8000))
                .andExpect(jsonPath("$.enhancementBatchStatus.allComplete").value(true))
                .andExpect(jsonPath("$.enhancementBatchStatus.deepenRegistrarBatches")
                        .value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/enhancements/batch/enhance-all")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"from\":1,\"to\":8000,\"batchSize\":250}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enhancementBatchEnhanceAll.wave").value(1303))
                .andExpect(jsonPath("$.enhancementBatchEnhanceAll.enhancedCount").value(8000))
                .andExpect(jsonPath("$.enhancementBatchEnhanceAll.expected").value(8000))
                .andExpect(jsonPath("$.enhancementBatchEnhanceAll.batchCount").value(32))
                .andExpect(jsonPath("$.enhancementBatchEnhanceAll.failedBatches").value(0))
                .andExpect(jsonPath("$.enhancementBatchEnhanceAll.passed").value(true));

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps[?(@.code=='ENHANCEMENT_BATCH_ENHANCE_ALL_LITE')]", hasSize(1)));
    }
}
