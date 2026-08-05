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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sarif303;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SarifMergeBoardApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncMergeAndTagArticles() throws Exception {
        mvc.perform(post("/api/v1/aspm/sarif-merge/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarifMerge.itemCount").value(greaterThanOrEqualTo(2)));

        mvc.perform(post("/api/v1/aspm/sarif-merge/merge")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarifMerge.mergedCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.sarifMerge.wave").value(303));

        mvc.perform(post("/api/v1/aspm/sarif-merge/tag-articles")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarifMerge.taggedCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.sarifMerge.wave").value(304));

        mvc.perform(get("/api/v1/aspm/sarif-merge/board")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarifMerge.items[0].articleTags").isArray())
                .andExpect(jsonPath("$.sarifMerge.items[0].articleTags.length()").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/aspm/sarif-merge/excerpt")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarifMerge.taggedCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.sarifMerge.byArticle").exists())
                .andExpect(jsonPath("$.sarifMerge.wave").value(309));

        mvc.perform(post("/api/v1/compliance/eu/counsel-pack/gap-brief")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.sarifMergeGaps.taggedCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euCounselPack.disclaimer").value("not legal advice"));
    }
}
