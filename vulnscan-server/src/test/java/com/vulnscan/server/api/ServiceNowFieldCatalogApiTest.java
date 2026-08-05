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
        "spring.datasource.url=jdbc:h2:mem:snow87;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class ServiceNowFieldCatalogApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncSearchBindPreviewAndFieldSync() throws Exception {
        mvc.perform(post("/api/v1/integrations/servicenow/field-catalog/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(8)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        mvc.perform(get("/api/v1/integrations/servicenow/field-catalog")
                        .header("X-API-Key", "test-key")
                        .param("q", "severity")
                        .param("custom", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.customCount").value(greaterThanOrEqualTo(1)));

        MvcResult created = mvc.perform(post("/api/v1/integrations/servicenow/field-maps")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "Severity SNOW bind",
                                  "sourcePath": "finding.severity",
                                  "snowFieldId": "u_severity",
                                  "valueTransform": "SEVERITY_TO_URGENCY",
                                  "direction": "BOTH"
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.provider").value("servicenow"))
                .andReturn();
        String mapId = mapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/integrations/servicenow/field-maps/" + mapId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"snowFieldId\":\"u_severity\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.catalogFieldId").value(notNullValue()))
                .andExpect(jsonPath("$.snowFieldId").value("u_severity"))
                .andExpect(jsonPath("$.catalogName").exists());

        mvc.perform(post("/api/v1/integrations/servicenow/field-maps/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"values\":{\"finding.severity\":\"HIGH\"}}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fields.u_severity").value(notNullValue()));

        mvc.perform(post("/api/v1/integrations/servicenow/tickets/INC000187/fields")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"values\":{\"finding.severity\":\"CRITICAL\"}}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.fields.u_severity").exists());
    }
}
