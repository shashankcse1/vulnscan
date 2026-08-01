package com.vulnscan.server.api;

import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sbomfresh;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SbomFreshnessOpsApiTest {

    @Autowired MockMvc mvc;
    @Autowired SbomRepository sbomRepository;

    @Test
    void freshnessStaleAndCompareEndpoints() throws Exception {
        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"maxCritical\":99,\"maxHigh\":99,\"maxSbomAgeDays\":7}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxSbomAgeDays").value(7));

        SbomEntity stale = new SbomEntity();
        stale.setId(UUID.randomUUID());
        stale.setTarget("wave50-stale");
        stale.setFormat("CycloneDX");
        stale.setContent("{\"bomFormat\":\"CycloneDX\",\"components\":[{\"name\":\"left-pad\",\"version\":\"1.0.0\",\"purl\":\"pkg:npm/left-pad@1.0.0\"}]}");
        stale.setCreatedAt(Instant.now().minus(30, ChronoUnit.DAYS));
        stale.setLastReevalAt(Instant.now().minus(30, ChronoUnit.DAYS));
        sbomRepository.save(stale);

        SbomEntity fresh = new SbomEntity();
        fresh.setId(UUID.randomUUID());
        fresh.setTarget("wave50-fresh");
        fresh.setFormat("CycloneDX");
        fresh.setContent("{\"bomFormat\":\"CycloneDX\",\"components\":[]}");
        fresh.setCreatedAt(Instant.now());
        fresh.setLastReevalAt(Instant.now());
        sbomRepository.save(fresh);

        mvc.perform(get("/api/v1/sboms/freshness").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxSbomAgeDays").value(7))
                .andExpect(jsonPath("$.stale").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items").isArray());

        mvc.perform(get("/api/v1/sboms/stale").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/sboms/" + stale.getId() + "/freshness").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.stale").value(true))
                .andExpect(jsonPath("$.freshness").value("STALE"));

        mvc.perform(post("/api/v1/sboms/" + fresh.getId() + "/reeval/compare")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomId").value(fresh.getId().toString()))
                .andExpect(jsonPath("$.scanId").exists())
                .andExpect(jsonPath("$.addedCount").exists());

        mvc.perform(post("/api/v1/sboms/reeval-stale")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.reevaluated").value(greaterThanOrEqualTo(1)));
    }
}
