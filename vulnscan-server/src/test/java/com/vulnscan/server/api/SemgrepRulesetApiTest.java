package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:semgrep67;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SemgrepRulesetApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void catalogBindResolveAndValidate() throws Exception {
        mvc.perform(get("/api/v1/policies/rulesets").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.bundled.length()").value(greaterThanOrEqualTo(5)));

        MvcResult created = mvc.perform(post("/api/v1/policies/rulesets")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "lab-ci-audit",
                                  "description": "Wave 67 lab",
                                  "configs": ["p/ci", "p/security-audit"],
                                  "languages": ["java"]
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("lab-ci-audit"))
                .andExpect(jsonPath("$.configs", hasItem("p/ci")))
                .andReturn();
        String rulesetId = mapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/policies/rulesets/validate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"configs\":[\"p/ci\",\"auto\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        mvc.perform(post("/api/v1/policies/rulesets/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"semgrepConfig\":\"p/secrets\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("options"))
                .andExpect(jsonPath("$.configs[0]").value("p/secrets"))
                .andExpect(jsonPath("$.semgrepArgs", hasItem("--config")));

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave67-app");
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        mvc.perform(put("/api/v1/applications/" + app.getId() + "/rulesets")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"rulesetIds\":[\"" + rulesetId + "\"],\"mode\":\"REPLACE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(1))
                .andExpect(jsonPath("$.resolved.source").value("application"))
                .andExpect(jsonPath("$.resolved.configs", hasItem("p/ci")));

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/rulesets")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bindings[0].name").value("lab-ci-audit"));

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/rulesets/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.configs", hasItem("p/security-audit")));

        mvc.perform(post("/api/v1/policies/rulesets/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"applicationId\":\"" + app.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("application"));

        mvc.perform(put("/api/v1/policies/rulesets/" + rulesetId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"description\":\"updated lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.description").value("updated lab"));

        mvc.perform(delete("/api/v1/policies/rulesets/" + rulesetId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }
}
