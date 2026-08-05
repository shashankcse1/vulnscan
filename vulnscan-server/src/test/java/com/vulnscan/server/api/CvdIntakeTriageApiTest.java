package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cvd162;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CvdIntakeTriageApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncEvaluateSpamUnspamFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cvd/intake/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.intake.upserted").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/public/cra/report")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"title\":\"Lab form — OpenSSL xz backdoor report duplicate\"," +
                                "\"description\":\"Similar report\",\"severity\":\"HIGH\"," +
                                "\"productRemoteId\":\"vulnscan-server\"," +
                                "\"reporterEmail\":\"spam+intake-dup@test.lab\"}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/compliance/cvd/intake/triage/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvdTriage.evaluated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvdTriage.wave").value(162))
                .andExpect(jsonPath("$.cvdTriage.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cvd/intake/triage/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvdTriage.total").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.cvdTriage.wave").value(162));

        MvcResult list = mvc.perform(get("/api/v1/compliance/cvd/intake")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        String id = mapper.readTree(list.getResponse().getContentAsString())
                .path("intake").path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/cvd/intake/triage/" + id + "/spam")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvdTriage.spam").value(true))
                .andExpect(jsonPath("$.cvdTriage.submission.status").value("SPAM"));

        mvc.perform(post("/api/v1/compliance/cvd/intake/triage/" + id + "/unspam")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cvdTriage.unspam").value(true))
                .andExpect(jsonPath("$.cvdTriage.submission.status").value("RECEIVED"));
    }
}
