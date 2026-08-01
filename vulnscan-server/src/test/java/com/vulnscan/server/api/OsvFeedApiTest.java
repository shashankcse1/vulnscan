package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:osv76;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class OsvFeedApiTest {

    @Autowired MockMvc mvc;

    @Test
    void seedQueryBatchHitSummaryPurge() throws Exception {
        mvc.perform(post("/api/v1/osv/cache/seed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.seeded").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/osv/query")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "ecosystem": "Maven",
                                  "package": "org.apache.logging.log4j:log4j-core",
                                  "version": "2.14.1"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cacheHit").value(true))
                .andExpect(jsonPath("$.vulnCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/osv/querybatch")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "queries": [
                                    {"ecosystem":"npm","package":"lodash","version":"4.17.20"},
                                    {"ecosystem":"PyPI","package":"django","version":"2.2.0"}
                                  ]
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cacheHits").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.count").value(2));

        mvc.perform(get("/api/v1/osv/vulns/GHSA-jfh8-c2jp-5v3q")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.found").value(true))
                .andExpect(jsonPath("$.cacheHit").value(true));

        mvc.perform(get("/api/v1/osv/cache/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.queryEntries").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.advisories").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.totalHits").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/osv/cache")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/osv/cache/purge?expiredOnly=false")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.purgedQueries").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/osv/cache/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.queryEntries").value(0));
    }
}
