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
        "spring.datasource.url=jdbc:h2:mem:cra157;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraSupportWatchDigestDeepenApiTest {

    @Autowired MockMvc mvc;

    @Test
    void evaluateDigestDeepenAndContinuousHookFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/cra/support-watches/digest-deepen/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatchDigest.wave").value(157))
                .andExpect(jsonPath("$.supportWatchDigest.scheduleEvent").value("digest.cra-support-watch"))
                .andExpect(jsonPath("$.supportWatchDigest.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/support-watches/digest-deepen")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"scheduleKind\":\"manual\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatchDigest.evaluate.watchesCreated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatchDigest.digest.openCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatchDigest.digest.scheduleEvent").value("digest.cra-support-watch"))
                .andExpect(jsonPath("$.supportWatchDigest.wave").value(157));

        mvc.perform(get("/api/v1/compliance/cra/support-watches/digest-deepen/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportWatchDigest.digestRuns").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.supportWatchDigest.wave").value(157));
    }
}
