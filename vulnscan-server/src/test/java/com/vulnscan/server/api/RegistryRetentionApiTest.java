package com.vulnscan.server.api;

import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.RegistryProjectImageEntity;
import com.vulnscan.core.repository.RegistryProjectImageRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:reg85;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class RegistryRetentionApiTest {

    @Autowired MockMvc mvc;
    @Autowired RegistryProjectRepository projectRepository;
    @Autowired RegistryProjectImageRepository imageRepository;

    @Test
    void policyImmutablePreviewExecuteAndSummary() throws Exception {
        RegistryProjectEntity proj = new RegistryProjectEntity();
        proj.setId(UUID.randomUUID());
        proj.setName("lib-app");
        proj.setRegistryHost("registry.example");
        proj.setProjectPath("lib/app");
        proj.setTags("latest,v1,v2,v3,v4");
        proj.setCreatedAt(Instant.now());
        projectRepository.save(proj);

        seedImage(proj.getId(), "latest", Instant.now());
        seedImage(proj.getId(), "v4", Instant.now().minus(1, ChronoUnit.DAYS));
        seedImage(proj.getId(), "v3", Instant.now().minus(5, ChronoUnit.DAYS));
        seedImage(proj.getId(), "v2", Instant.now().minus(40, ChronoUnit.DAYS));
        seedImage(proj.getId(), "v1", Instant.now().minus(60, ChronoUnit.DAYS));
        seedImage(proj.getId(), "release-1.0.0", Instant.now().minus(10, ChronoUnit.DAYS));

        mvc.perform(put("/api/v1/registries/projects/" + proj.getId() + "/retention-policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"keep-recent\",\"keepLastN\":2,\"keepDays\":30,"
                                + "\"tagPattern\":\".*\",\"alwaysKeepLatest\":true,\"enabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keepLastN").value(2));

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/immutable-tags")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"tagPattern\":\"release-.*\",\"reason\":\"prod releases\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tagPattern").value("release-.*"))
                .andExpect(jsonPath("$.imagesMarked").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/immutable-tags/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"tag\":\"release-1.0.0\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.immutable").value(true))
                .andExpect(jsonPath("$.overwriteAllowed").value(false));

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/retention-policy/preview")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.wouldDelete").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.protected").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/retention-policy/execute")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.runId").isNotEmpty());

        mvc.perform(get("/api/v1/registries/projects/" + proj.getId() + "/retention-policy/runs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/registries/retention/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policies").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.immutableRules").value(greaterThanOrEqualTo(1)));

        // cleanup delete path
        var listed = mvc.perform(get("/api/v1/registries/projects/" + proj.getId() + "/immutable-tags")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String ruleId = new com.fasterxml.jackson.databind.ObjectMapper()
                .readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();
        mvc.perform(delete("/api/v1/registries/projects/" + proj.getId() + "/immutable-tags/" + ruleId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }

    private void seedImage(UUID projectId, String tag, Instant seen) {
        RegistryProjectImageEntity img = new RegistryProjectImageEntity();
        img.setId(UUID.randomUUID());
        img.setProjectId(projectId);
        img.setImageRef("registry.example/lib/app:" + tag);
        img.setTag(tag);
        img.setDigest("sha256:" + tag.hashCode());
        img.setLastSeenAt(seen);
        imageRepository.save(img);
    }
}
