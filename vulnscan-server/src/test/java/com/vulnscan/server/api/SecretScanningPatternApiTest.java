package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ss82;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SecretScanningPatternApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindPolicyEvaluateAndSummary() throws Exception {
        mvc.perform(post("/api/v1/ci/secret-scanning/patterns/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"org\":\"acme\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("patterns-forceSeed"));

        mvc.perform(get("/api/v1/ci/secret-scanning/patterns")
                        .header("X-API-Key", "test-key")
                        .param("q", "acme"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/ci/secret-scanning/patterns")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String patternId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/ci/secret-scanning/patterns/" + patternId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ownerRepo\":\"acme/demo\",\"ownerOrg\":\"acme\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.ownerRepo").value("acme/demo"));

        mvc.perform(get("/api/v1/ci/secret-scanning/push-protection")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(put("/api/v1/ci/secret-scanning/push-protection")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scope\":\"REPO\",\"ownerRepo\":\"acme/demo\",\"mode\":\"BLOCK\",\"enabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scope").value("REPO"))
                .andExpect(jsonPath("$.mode").value("BLOCK"));

        mvc.perform(post("/api/v1/ci/secret-scanning/push-protection/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ownerRepo\":\"acme/demo\",\"ownerOrg\":\"acme\","
                                + "\"content\":\"token=ACME_INTERNALTOKENVALUE1234567890 and staging_pwd_abcdefghijklmnop\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.blocked").value(true))
                .andExpect(jsonPath("$.matchCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.matches[0].redacted").isString());

        mvc.perform(post("/api/v1/ci/secret-scanning/push-protection/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ownerOrg\":\"acme\",\"content\":\"clean content without secrets\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(true))
                .andExpect(jsonPath("$.preview").value(true));

        mvc.perform(get("/api/v1/ci/secret-scanning/patterns/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.patterns").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.policies").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)));
    }
}
