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

/** Wave 181/182 — EU article traceability registry + evidence-completeness engine lite. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu181;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuArticleTraceabilityApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncListSummaryReadinessExportFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/articles/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.wave").value(181))
                .andExpect(jsonPath("$.euArticles.articlesSeeded").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euArticles.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/articles")
                        .header("X-API-Key", "test-key")
                        .param("limit", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euArticles.items[0].code").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.wave").value(181));

        mvc.perform(get("/api/v1/compliance/eu/articles").header("X-API-Key", "test-key")
                        .param("framework", "CRA"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/articles/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.articles").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euArticles.bindingsTotal").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euArticles.wave").value(181));

        // Wave 182 — evidence completeness engine score assertions
        mvc.perform(get("/api/v1/compliance/eu/articles/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.articlesTotal").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euArticles.articleScores[0].scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.articleScores[0].status").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.gapCount").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.euArticles.wave").value(181));

        mvc.perform(get("/api/v1/compliance/eu/articles/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.export.format").value("EU_ARTICLE_TRACE_BOARD_PACK"))
                .andExpect(jsonPath("$.euArticles.export.articleScores").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.export.articles[0].controls").value(notNullValue()))
                .andExpect(jsonPath("$.euArticles.wave").value(181));
    }
}
