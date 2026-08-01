package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.fasterxml.jackson.databind.ObjectMapper;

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
        "spring.datasource.url=jdbc:h2:mem:jira66;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class JiraFieldMapApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void fieldMapCrudPreviewSyncInboundAndAttachment() throws Exception {
        MvcResult created = mvc.perform(post("/api/v1/integrations/jira/field-maps")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "Severity map",
                                  "sourcePath": "finding.severity",
                                  "jiraFieldId": "customfield_10010",
                                  "valueTransform": "SEVERITY_TO_JIRA",
                                  "direction": "BOTH"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jiraFieldId").value("customfield_10010"))
                .andExpect(jsonPath("$.sourcePath").value("finding.severity"))
                .andReturn();

        String mapId = mapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/integrations/jira/field-maps")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "CVE map",
                                  "sourcePath": "finding.cveId",
                                  "jiraFieldId": "10020",
                                  "direction": "OUTBOUND"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jiraFieldId").value("customfield_10020"));

        mvc.perform(get("/api/v1/integrations/jira/field-maps")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)));

        mvc.perform(post("/api/v1/integrations/jira/field-maps/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "values": {
                                    "finding.severity": "HIGH",
                                    "finding.cveId": "CVE-2024-9999"
                                  }
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fields.customfield_10010").value("High"))
                .andExpect(jsonPath("$.fields.customfield_10020").value("CVE-2024-9999"));

        mvc.perform(post("/api/v1/integrations/tickets/VS-DEMO66/fields")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "dryRun": true,
                                  "values": {
                                    "finding.severity": "CRITICAL",
                                    "finding.cveId": "CVE-2024-0001"
                                  }
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.fields.customfield_10010").value("Highest"));

        mvc.perform(post("/api/v1/integrations/tickets/VS-DEMO66/fields")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "dryRun": false,
                                  "values": {
                                    "finding.severity": "MEDIUM"
                                  }
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.delivery.delivered").value(true))
                .andExpect(jsonPath("$.delivery.mode").value("jira-offline"));

        mvc.perform(get("/api/v1/integrations/tickets/VS-DEMO66/fields/sync-state")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/tickets/webhook")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "ticketKey": "VS-DEMO66",
                                  "provider": "jira",
                                  "status": "In Progress",
                                  "issue": {
                                    "key": "VS-DEMO66",
                                    "fields": {
                                      "customfield_10010": "High",
                                      "status": { "name": "In Progress" }
                                    }
                                  }
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.customFields.applied").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/tickets/VS-DEMO66/attachments")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "filename": "evidence.txt",
                                  "contentType": "text/plain",
                                  "sizeBytes": 42
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("local"))
                .andExpect(jsonPath("$.filename").value("evidence.txt"));

        mvc.perform(get("/api/v1/integrations/tickets/VS-DEMO66/attachments")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(put("/api/v1/integrations/jira/field-maps/" + mapId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true,\"valueTransform\":\"UPPER\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valueTransform").value("UPPER"));

        mvc.perform(delete("/api/v1/integrations/jira/field-maps/" + mapId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }
}
