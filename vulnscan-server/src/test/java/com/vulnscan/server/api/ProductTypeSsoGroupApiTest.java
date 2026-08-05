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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ptsso96;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class ProductTypeSsoGroupApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindApplyEvaluateAndExport() throws Exception {
        mvc.perform(post("/api/v1/product-types/seed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"bindExisting\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.created").value(greaterThanOrEqualTo(3)));

        MvcResult listed = mvc.perform(get("/api/v1/product-types")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String typeId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/product-types/sso-groups/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"autoBind\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.mode").value("groups-forceSeed"));

        mvc.perform(get("/api/v1/product-types/sso-groups")
                        .header("X-API-Key", "test-key")
                        .param("q", "appsec"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/product-types/" + typeId + "/sso-groups/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"groupKey\":\"eng-appsec\",\"role\":\"LEAD\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("LEAD"))
                .andExpect(jsonPath("$.groupKey").value("eng-appsec"));

        mvc.perform(post("/api/v1/product-types/sso-groups/apply")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"productTypeId\":\"" + typeId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.membersApplied").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/product-types/" + typeId + "/members")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/product-types/" + typeId + "/acl/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"subject\":\"alice\",\"action\":\"LEAD\",\"groups\":[\"eng-appsec\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("ALLOW"))
                .andExpect(jsonPath("$.matchedRole").value("LEAD"))
                .andExpect(jsonPath("$.matchedVia").value("SSO_GROUP"));

        mvc.perform(post("/api/v1/product-types/" + typeId + "/acl/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"subject\":\"bob\",\"action\":\"MANAGE\",\"groups\":[\"dev-platform\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decision").value("DENY"));

        mvc.perform(get("/api/v1/product-types/sso-groups/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.groups").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.bindings").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.ssoGroupMembers").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/product-types/sso-groups/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.format").value("csv"))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));
    }
}
