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
        "spring.datasource.url=jdbc:h2:mem:zap75;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class ZapPolicyApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void catalogBindResolveAndValidate() throws Exception {
        mvc.perform(get("/api/v1/policies/zap-policies").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.bundled.length()").value(greaterThanOrEqualTo(6)));

        MvcResult created = mvc.perform(post("/api/v1/policies/zap-policies")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "name": "lab-ajax-ci",
                                  "description": "Wave 75 lab",
                                  "scanMode": "BASELINE",
                                  "ajaxSpider": true,
                                  "alertThreshold": "LOW",
                                  "maxDurationMin": 8,
                                  "failOnWarn": true
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("lab-ajax-ci"))
                .andExpect(jsonPath("$.ajaxSpider").value(true))
                .andReturn();
        String policyId = mapper.readTree(created.getResponse().getContentAsString()).path("id").asText();

        mvc.perform(post("/api/v1/policies/zap-policies/validate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanMode\":\"BASELINE\",\"alertThreshold\":\"MEDIUM\",\"maxDurationMin\":5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.zapArgs", hasItem("-m")));

        mvc.perform(post("/api/v1/policies/zap-policies/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanMode\":\"BASELINE\",\"alertThreshold\":\"HIGH\",\"ajaxSpider\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("options"))
                .andExpect(jsonPath("$.ajaxSpider").value(true))
                .andExpect(jsonPath("$.zapArgs", hasItem("-j")));

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave75-app");
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        mvc.perform(put("/api/v1/applications/" + app.getId() + "/zap-policies")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"policyIds\":[\"" + policyId + "\"],\"mode\":\"REPLACE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(1))
                .andExpect(jsonPath("$.resolved.source").value("application"))
                .andExpect(jsonPath("$.resolved.alertThreshold").value("LOW"));

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/zap-policies")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bindings[0].name").value("lab-ajax-ci"));

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/zap-policies/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanMode").value("BASELINE"))
                .andExpect(jsonPath("$.zapArgs", hasItem("-l")));

        mvc.perform(put("/api/v1/policies/zap-policies/" + policyId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"description\":\"updated lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.description").value("updated lab"));

        mvc.perform(delete("/api/v1/policies/zap-policies/" + policyId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }
}
