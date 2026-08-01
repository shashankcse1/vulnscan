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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:qp68;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class QualityProfileApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void catalogCopyActivateBindAndResolve() throws Exception {
        mvc.perform(get("/api/v1/policies/quality-profiles?language=java")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.bundled.length()").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/policies/quality-profiles?language=java")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String sourceId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("profiles").path(0).path("id").asText();

        MvcResult copied = mvc.perform(post("/api/v1/policies/quality-profiles/copy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"sourceId\":\"" + sourceId + "\",\"name\":\"Lab Java Profile\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Lab Java Profile"))
                .andExpect(jsonPath("$.language").value("java"))
                .andExpect(jsonPath("$.activationCount").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String profileId = mapper.readTree(copied.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/policies/quality-profiles/" + profileId + "/deactivate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ruleKey\":\"builtin:hardcoded-password\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));

        mvc.perform(post("/api/v1/policies/quality-profiles/" + profileId + "/activate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ruleKey\":\"builtin:hardcoded-password\",\"severity\":\"CRITICAL\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.severity").value("CRITICAL"));

        mvc.perform(post("/api/v1/policies/quality-profiles/validate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"language\":\"java\",\"ruleKeys\":[\"builtin:sql-injection-sink\",\"sast.sql-injection\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true));

        mvc.perform(post("/api/v1/policies/quality-profiles/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"profileId\":\"" + profileId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.filtering").value(true))
                .andExpect(jsonPath("$.source").value("profile"))
                .andExpect(jsonPath("$.activeRules", hasItem("builtin:sql-injection-sink")));

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave68-app");
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        mvc.perform(put("/api/v1/applications/" + app.getId() + "/quality-profiles")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"profileIds\":[\"" + profileId + "\"],\"mode\":\"REPLACE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(1))
                .andExpect(jsonPath("$.resolved.filtering").value(true))
                .andExpect(jsonPath("$.resolved.source").value("application"));

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/quality-profiles/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.filtering").value(true))
                .andExpect(jsonPath("$.activeRules", hasItem("builtin:command-injection")));
    }
}
