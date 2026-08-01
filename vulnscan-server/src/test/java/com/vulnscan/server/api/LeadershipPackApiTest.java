package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:leadership;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class LeadershipPackApiTest {

    @Autowired MockMvc mvc;

    @Test
    void briefScorecardBoardPackHonestGapsOk() throws Exception {
        mvc.perform(get("/api/v1/cnapp/leadership/brief").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilityCount").value(8))
                .andExpect(jsonPath("$.capabilities", hasSize(8)))
                .andExpect(jsonPath("$.cue").exists())
                .andExpect(jsonPath("$.compositeScore").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/scorecard").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dimensions", hasSize(6)))
                .andExpect(jsonPath("$.grade").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/board-pack").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scorecard").exists())
                .andExpect(jsonPath("$.board").exists())
                .andExpect(jsonPath("$.businessContext").exists())
                .andExpect(jsonPath("$.nextActions").isArray());

        mvc.perform(get("/api/v1/cnapp/leadership/honest-gaps").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.gaps", hasSize(greaterThanOrEqualTo(6))));
    }

    @Test
    void wave28LeadersDepthOk() throws Exception {
        mvc.perform(get("/api/v1/cnapp/leadership/depth-brief").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilityCount").value(7))
                .andExpect(jsonPath("$.completenessPercent").exists());

        mvc.perform(post("/api/v1/cnapp/leadership/scorecard/snapshot").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshotId").exists())
                .andExpect(jsonPath("$.compositeScore").exists());

        mvc.perform(get("/api/v1/cnapp/leadership/scorecard/trends").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/leadership/business-context-risk").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.vulns").isArray());

        mvc.perform(get("/api/v1/cnapp/leadership/platform-completeness").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matrix", hasSize(greaterThanOrEqualTo(8))));

        mvc.perform(get("/api/v1/cnapp/leadership/evidence-pack").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sections").exists());
    }
}
