package com.vulnscan.server.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave 196 — TenantAccessGuard contract: once a request carries X-Tenant-Id, EU / MSSP / capsule
 * resources belonging to another tenant are denied rather than served.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:guard196;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class TenantAccessGuardApiTest {

    private static final String KEY = "test-key";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    @Test
    void euArticlesAreInvisibleAndUnreadableAcrossTenants() throws Exception {
        String tenantA = createTenant("guard-art-a", "Guard Article A");
        String tenantB = createTenant("guard-art-b", "Guard Article B");

        // Tenant A seeds its own article traceability registry.
        mvc.perform(post("/api/v1/compliance/eu/articles/sync")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.articlesSeeded").value(greaterThanOrEqualTo(1)));

        Map<String, Object> listA = body(get("/api/v1/compliance/eu/articles"), tenantA).get("euArticles");
        assertThat(intVal(listA.get("count")))
                .as("tenant A must see the articles it just synced")
                .isGreaterThanOrEqualTo(1);
        String articleId = String.valueOf(items(listA).get(0).get("articleId"));

        // Tenant B never sees tenant A's rows in the list...
        Map<String, Object> listB = body(get("/api/v1/compliance/eu/articles"), tenantB).get("euArticles");
        assertThat(intVal(listB.get("count")))
                .as("cross-tenant list leak: tenant B must not see tenant A's articles")
                .isZero();

        // ...and a direct fetch by id is denied by TenantAccessGuard.
        mvc.perform(get("/api/v1/compliance/eu/articles/" + articleId)
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value(org.hamcrest.Matchers.containsString("Cross-tenant access denied")));

        // Owner still reads its own resource by id.
        mvc.perform(get("/api/v1/compliance/eu/articles/" + articleId)
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.tenantId").value(tenantA));

        // Documented soft-tenant behaviour: the ADMIN ops api-key with no X-Tenant-Id stays unscoped
        // (single-tenant VPC operations) and still sees the rows.
        mvc.perform(get("/api/v1/compliance/eu/articles").header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.count").value(greaterThanOrEqualTo(1)));
    }

    @Test
    void signedEvidenceCapsulesAreDeniedAcrossTenants() throws Exception {
        String tenantA = createTenant("guard-cap-a", "Guard Capsule A");
        String tenantB = createTenant("guard-cap-b", "Guard Capsule B");

        String sealed = mvc.perform(post("/api/v1/compliance/capsules/seal")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"capsuleType\":\"EU_READINESS\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.sealed").value(true))
                .andReturn().getResponse().getContentAsString();
        String capsuleId = String.valueOf(map(read(sealed).get("capsules")).get("id"));

        mvc.perform(get("/api/v1/compliance/capsules/" + capsuleId + "/export")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.format").value("EVIDENCE_CAPSULE_SNEAKERNET"));

        mvc.perform(get("/api/v1/compliance/capsules/" + capsuleId + "/export")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value(org.hamcrest.Matchers.containsString("Cross-tenant access denied")));

        mvc.perform(get("/api/v1/compliance/capsules")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.count").value(0));
    }

    @Test
    void euSlaBoardAlertsAreDeniedAcrossTenants() throws Exception {
        String tenantA = createTenant("guard-sla-a", "Guard SLA A");
        String tenantB = createTenant("guard-sla-b", "Guard SLA B");

        mvc.perform(post("/api/v1/compliance/eu/sla-board/alerts/sync")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.seeded").value(greaterThanOrEqualTo(1)));

        Map<String, Object> listA = body(get("/api/v1/compliance/eu/sla-board/alerts"), tenantA)
                .get("euSlaAlerts");
        String alertId = String.valueOf(items(listA).get(0).get("id"));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.count").value(0));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/alerts/" + alertId)
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value(org.hamcrest.Matchers.containsString("Cross-tenant access denied")));

        // Acking someone else's alert is a write path and must fail closed too.
        mvc.perform(post("/api/v1/compliance/eu/sla-board/alerts/" + alertId + "/ack")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    // --- helpers ---

    private Map<String, Map<String, Object>> body(MockHttpServletRequestBuilder rb, String tenantId)
            throws Exception {
        String json = mvc.perform(rb.header("X-API-Key", KEY).header("X-Tenant-Id", tenantId))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Map<String, Object> parsed = read(json);
        Map<String, Map<String, Object>> out = new java.util.LinkedHashMap<>();
        parsed.forEach((k, v) -> out.put(k, map(v)));
        return out;
    }

    private Map<String, Object> read(String json) throws Exception {
        return mapper.readValue(json, new TypeReference<>() { });
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(Map<String, Object> section) {
        return (List<Map<String, Object>>) section.get("items");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : Map.of();
    }

    private static int intVal(Object v) {
        return v instanceof Number n ? n.intValue() : 0;
    }

    private String createTenant(String slug, String name) throws Exception {
        String json = mvc.perform(post("/api/v1/tenants")
                        .header("X-API-Key", KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"" + slug + "\",\"name\":\"" + name + "\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return String.valueOf(read(json).get("id"));
    }
}
