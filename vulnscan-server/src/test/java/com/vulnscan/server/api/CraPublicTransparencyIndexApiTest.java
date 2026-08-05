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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cra156;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraPublicTransparencyIndexApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncAdminAndPublicIndexFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/public-index/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicIndex.indexed").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicIndex.publishedSboms").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicIndex.publishedDocs").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicIndex.wave").value(156))
                .andExpect(jsonPath("$.publicIndex.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/public-index/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicIndex.activeProducts").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicIndex.sbomPublished").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicIndex.docPublished").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.publicIndex.wave").value(156));

        mvc.perform(get("/api/v1/compliance/cra/public-index/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicIndex.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.publicIndex.wave").value(156));

        mvc.perform(get("/api/v1/public/cra/index"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicIndex.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.publicIndex.items[0].remoteId").value(notNullValue()))
                .andExpect(jsonPath("$.publicIndex.items[0].sbomPublished").value(notNullValue()))
                .andExpect(jsonPath("$.publicIndex.items[0].docPublished").value(notNullValue()))
                .andExpect(jsonPath("$.publicIndex.items[0].dossierExcerptCount").value(notNullValue()))
                .andExpect(jsonPath("$.publicIndex.wave").value(156));
    }
}
