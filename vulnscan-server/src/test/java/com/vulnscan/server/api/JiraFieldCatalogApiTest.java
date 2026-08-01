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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:jira79;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class JiraFieldCatalogApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncSearchBindAndAttachmentCue() throws Exception {
        mvc.perform(post("/api/v1/integrations/jira/field-catalog/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        mvc.perform(get("/api/v1/integrations/jira/field-catalog")
                        .header("X-API-Key", "test-key")
                        .param("q", "severity")
                        .param("custom", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.customCount").value(greaterThanOrEqualTo(1)));

        MvcResult created = mvc.perform(post("/api/v1/integrations/jira/field-maps")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "Severity catalog bind",
                                  "sourcePath": "finding.severity",
                                  "jiraFieldId": "customfield_10010",
                                  "valueTransform": "SEVERITY_TO_JIRA",
                                  "direction": "BOTH"
                                }
                                """))
                .andExpect(status().isOk())
                .andReturn();
        String mapId = mapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/integrations/jira/field-maps/" + mapId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"jiraFieldId\":\"customfield_10010\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.catalogFieldId").value(notNullValue()))
                .andExpect(jsonPath("$.jiraFieldId").value("customfield_10010"))
                .andExpect(jsonPath("$.catalogName").exists());

        MvcResult att = mvc.perform(post("/api/v1/integrations/tickets/VS-DEMO79/attachments")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "filename": "evidence-wave79.pdf",
                                  "contentType": "application/pdf",
                                  "sizeBytes": 2048
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.downloadCue").value(notNullValue()))
                .andExpect(jsonPath("$.mimeValidated").value(true))
                .andReturn();
        String attId = mapper.readTree(att.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(get("/api/v1/integrations/tickets/VS-DEMO79/attachments/" + attId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.downloadCue").value(notNullValue()))
                .andExpect(jsonPath("$.downloadAvailable").value(false));
    }
}
