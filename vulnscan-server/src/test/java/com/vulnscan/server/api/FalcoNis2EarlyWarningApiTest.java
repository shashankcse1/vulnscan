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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:falco297;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class FalcoNis2EarlyWarningApiTest {

    @Autowired MockMvc mvc;

    @Test
    void fromFalcoDryRunAndCreate() throws Exception {
        mvc.perform(post("/api/v1/compliance/nis2/incidents/from-falco")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true,\"events\":[{\"rule\":\"shell-spawn\",\"priority\":\"CRITICAL\",\"output\":\"Critical shell\",\"hostname\":\"lab-01\"}]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EarlyWarning.earlyWarningCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nis2EarlyWarning.earlyWarnings[0].entityType").value("ESSENTIAL"))
                .andExpect(jsonPath("$.nis2EarlyWarning.wave").value(297))
                .andExpect(jsonPath("$.nis2EarlyWarning.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/nis2/incidents/from-falco")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"events\":[{\"rule\":\"network-connect\",\"priority\":\"ERROR\",\"output\":\"Unexpected outbound\",\"hostname\":\"lab-02\"}]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nis2EarlyWarning.createdIncident").exists());
    }
}
