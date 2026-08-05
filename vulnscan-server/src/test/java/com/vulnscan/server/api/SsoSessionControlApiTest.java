package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Role;
import com.vulnscan.server.VulnScanServerApplication;
import com.vulnscan.server.security.SsoSessionControlService;
import com.vulnscan.server.security.SsoSessionStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sso93;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SsoSessionControlApiTest {

    @Autowired MockMvc mvc;
    @Autowired SsoSessionControlService sessionControlService;
    @Autowired SsoSessionStore sessionStore;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void seedListRevokeLogoutExportAndSummary() throws Exception {
        mvc.perform(post("/api/v1/auth/sessions/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)));

        MvcResult listed = mvc.perform(get("/api/v1/auth/sessions")
                        .header("X-API-Key", "test-key")
                        .param("active", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.items[0].fingerprint").value(not(nullValue())))
                .andExpect(jsonPath("$.items[0].token").doesNotExist())
                .andExpect(jsonPath("$.items[0].tokenSha256").doesNotExist())
                .andReturn();

        String revokeId = null;
        for (var n : mapper.readTree(listed.getResponse().getContentAsString()).path("items")) {
            if ("alice@example.com".equals(n.path("subject").asText())) {
                revokeId = n.path("id").asText();
                break;
            }
        }
        if (revokeId == null) throw new AssertionError("alice seed session missing");

        mvc.perform(post("/api/v1/auth/sessions/" + revokeId + "/revoke")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"reason\":\"wave93-lab-revoke\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false))
                .andExpect(jsonPath("$.revokeReason").value("wave93-lab-revoke"));

        mvc.perform(get("/api/v1/auth/sessions/events")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/auth/sessions/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.csv").isNotEmpty());

        mvc.perform(get("/api/v1/auth/sessions/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.revoked").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.oidc").value(greaterThanOrEqualTo(1)));

        // Real logout path: issue lab token, logout, resolve fails
        String token = sessionControlService.issueLab("dave@example.com", Role.ANALYST, "OIDC");
        mvc.perform(get("/api/v1/auth/session")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.subject").value("dave@example.com"));

        mvc.perform(post("/api/v1/auth/session/logout")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revoked").value(true));

        org.junit.jupiter.api.Assertions.assertTrue(sessionStore.resolve(token).isEmpty());
    }
}
