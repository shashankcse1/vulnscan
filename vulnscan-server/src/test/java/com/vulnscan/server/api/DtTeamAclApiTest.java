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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:dt81;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class DtTeamAclApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindAclAndNotifications() throws Exception {
        mvc.perform(post("/api/v1/integrations/dependency-track/teams/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("teams-forceSeed"));

        mvc.perform(get("/api/v1/integrations/dependency-track/teams")
                        .header("X-API-Key", "test-key")
                        .param("q", "AppSec"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items[0].memberCount").value(greaterThanOrEqualTo(1)));

        MvcResult teams = mvc.perform(get("/api/v1/integrations/dependency-track/teams")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String teamId = mapper.readTree(teams.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/integrations/dependency-track/teams/" + teamId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"localGroup\":\"appsec-reviewers\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.localGroup").value("appsec-reviewers"));

        mvc.perform(post("/api/v1/integrations/dependency-track/acl/seed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));

        MvcResult projects = mvc.perform(get("/api/v1/integrations/dependency-track/projects")
                        .header("X-API-Key", "test-key")
                        .param("limit", "1"))
                .andExpect(status().isOk())
                .andReturn();
        String projectId = mapper.readTree(projects.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(put("/api/v1/integrations/dependency-track/projects/" + projectId + "/acl")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"teamId\":\"" + teamId + "\",\"role\":\"ANALYZE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ANALYZE"))
                .andExpect(jsonPath("$.teamId").value(teamId));

        mvc.perform(get("/api/v1/integrations/dependency-track/projects/" + projectId + "/acl")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/dependency-track/notifications/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)));

        // create a local notification channel for preview bind
        mvc.perform(post("/api/v1/notification-channels")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"dt-lab\",\"type\":\"generic\",\"url\":\"http://127.0.0.1:9/hook\",\"events\":\"finding.created,policy.violation,sbom.ingested\",\"enabled\":true}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/integrations/dependency-track/notifications/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"limit\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items[0].localEvent").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/dependency-track/teams/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.teams").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.projectsWithAcl").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.notificationRules").value(greaterThanOrEqualTo(3)));
    }
}
