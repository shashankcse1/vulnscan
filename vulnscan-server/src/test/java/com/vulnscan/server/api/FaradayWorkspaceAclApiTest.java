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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:fwacl97;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class FaradayWorkspaceAclApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncSeedMembersEvaluateSummaryAndExport() throws Exception {
        mvc.perform(post("/api/v1/integrations/faraday/workspaces/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/integrations/faraday/workspaces")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String wsId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/integrations/faraday/workspaces/" + wsId + "/acl/seed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/integrations/faraday/workspaces/" + wsId + "/members")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/integrations/faraday/workspaces/" + wsId + "/members")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"subject\":\"guest\",\"role\":\"VIEWER\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").value("guest"));

        MvcResult members = mvc.perform(get("/api/v1/integrations/faraday/workspaces/" + wsId + "/members")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String memberId = null;
        var items = mapper.readTree(members.getResponse().getContentAsString()).path("items");
        for (int i = 0; i < items.size(); i++) {
            if ("guest".equals(items.path(i).path("subject").asText())) {
                memberId = items.path(i).path("id").asText();
                break;
            }
        }

        mvc.perform(put("/api/v1/integrations/faraday/workspaces/" + wsId + "/members/" + memberId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"role\":\"ANALYST\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("ANALYST"));

        mvc.perform(post("/api/v1/integrations/faraday/workspaces/" + wsId + "/acl/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"subject\":\"faraday-lead\",\"action\":\"MANAGE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("ALLOW"))
                .andExpect(jsonPath("$.matchedRole").value("LEAD"));

        mvc.perform(post("/api/v1/integrations/faraday/workspaces/" + wsId + "/acl/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"subject\":\"observer\",\"action\":\"MANAGE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("DENY"));

        mvc.perform(get("/api/v1/integrations/faraday/workspaces/acl/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.withAcl").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.members").value(greaterThanOrEqualTo(4)));

        mvc.perform(get("/api/v1/integrations/faraday/workspaces/" + wsId + "/acl/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.format").value("csv"))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(4)));

        mvc.perform(delete("/api/v1/integrations/faraday/workspaces/" + wsId + "/members/" + memberId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }
}
