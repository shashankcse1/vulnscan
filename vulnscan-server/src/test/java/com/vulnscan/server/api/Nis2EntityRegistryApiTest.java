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

/** Wave 285 — NIS2 entity registry lite (in-memory lab). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:nis2entity285;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Nis2EntityRegistryApiTest {

    @Autowired MockMvc mvc;

    @Test
    void listSummarySyncFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/nis2/entities")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Entities.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Entities.entities[0].criticality").value(notNullValue()))
                .andExpect(jsonPath("$.nis2Entities.wave").value(285));

        mvc.perform(get("/api/v1/compliance/nis2/entities/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Entities.essential").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2Entities.wave").value(285));

        mvc.perform(post("/api/v1/compliance/nis2/entities/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2Entities.entitiesUpserted").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.nis2Entities.cue").value(notNullValue()));
    }
}
