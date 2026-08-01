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
        "spring.datasource.url=jdbc:h2:mem:iac71;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class IacRulesetApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void catalogBindResolveAndValidate() throws Exception {
        mvc.perform(get("/api/v1/policies/iac-rulesets").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.bundled.length()").value(greaterThanOrEqualTo(6)));

        MvcResult created = mvc.perform(post("/api/v1/policies/iac-rulesets")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "lab-tf-k8s",
                                  "description": "Wave 71 lab",
                                  "frameworks": ["terraform", "kubernetes"],
                                  "severity": "HIGH",
                                  "engine": "BOTH"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("lab-tf-k8s"))
                .andExpect(jsonPath("$.frameworks", hasItem("terraform")))
                .andReturn();
        String rulesetId = mapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/policies/iac-rulesets/validate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"frameworks\":[\"terraform\"],\"severity\":\"MEDIUM\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.checkovArgs", hasItem("--framework")));

        mvc.perform(post("/api/v1/policies/iac-rulesets/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"frameworks\":[\"dockerfile\"],\"severity\":\"HIGH\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("options"))
                .andExpect(jsonPath("$.frameworks[0]").value("dockerfile"))
                .andExpect(jsonPath("$.checkovArgs", hasItem("--framework")))
                .andExpect(jsonPath("$.trivyArgs", hasItem("--severity")));

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave71-app");
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        mvc.perform(put("/api/v1/applications/" + app.getId() + "/iac-rulesets")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"rulesetIds\":[\"" + rulesetId + "\"],\"mode\":\"REPLACE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(1))
                .andExpect(jsonPath("$.resolved.source").value("application"))
                .andExpect(jsonPath("$.resolved.frameworks", hasItem("terraform")));

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/iac-rulesets")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bindings[0].name").value("lab-tf-k8s"));

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/iac-rulesets/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.frameworks", hasItem("kubernetes")))
                .andExpect(jsonPath("$.severity").value("HIGH"));

        mvc.perform(post("/api/v1/policies/iac-rulesets/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"applicationId\":\"" + app.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("application"));

        mvc.perform(put("/api/v1/policies/iac-rulesets/" + rulesetId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"description\":\"updated lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.description").value("updated lab"));

        mvc.perform(delete("/api/v1/policies/iac-rulesets/" + rulesetId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }
}
