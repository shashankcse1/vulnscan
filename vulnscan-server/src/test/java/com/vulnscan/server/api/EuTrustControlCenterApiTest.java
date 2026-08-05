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

/** Wave 185 — Trust Control Center deepen contract (Waves 181–184 surfaces). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu185;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuTrustControlCenterApiTest {

    @Autowired MockMvc mvc;

    @Test
    void trustControlCenterArticleCounselQesContract() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/articles/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.articlesSeeded").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euArticles.bindingsEvaluated").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/articles/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.scoringFormula").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.wave").value(181));

        mvc.perform(get("/api/v1/compliance/eu/articles/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.export.format").value("EU_ARTICLE_TRACE_BOARD_PACK"))
                .andExpect(jsonPath("$.euArticles.export.articles").isArray());

        mvc.perform(get("/api/v1/compliance/eu/counsel-pack")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.disclaimer").value(notNullValue()))
                .andExpect(jsonPath("$.euCounselPack.articles").isArray());

        mvc.perform(get("/api/v1/compliance/eu/counsel-pack/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.export.disclaimer").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/qes-handoff/prepare")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/qes-handoff/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.packs").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/modules")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCompliance.items").isArray())
                .andExpect(jsonPath("$.euCompliance.items.length()").value(greaterThanOrEqualTo(1)));
    }
}
