package com.vulnscan.server.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuSlaBoardAlertEntity;
import com.vulnscan.core.repository.EuSlaBoardAlertRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave 198/199/200 — MSSP portal composes LIVE per-customer-tenant state (scorecard grade,
 * EU readiness, capsule link, open SLA alerts) and hands off a hashed evidence manifest.
 * Another MSSP tenant sees none of it.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:mssp198;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy=",
        "vulnscan.tenant.kek=dnVsbnNjYW4tdGVzdC10ZW5hbnQta2VrLTMyYnl0ZXM="
})
class MsspPortalApiTest {

    private static final String KEY = "test-key";
    /** Wave 132 lab customer tenant for "acme-bank". */
    private static final UUID ACME_TENANT = UUID.fromString("a1000001-0000-4000-8000-000000000001");

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;
    @Autowired EuSlaBoardAlertRepository slaAlertRepository;

    @Test
    void portalComposesLiveCustomerStateAndHandsOffHashedEvidence() throws Exception {
        String msspA = createTenant("portal-mssp-a", "Portal MSSP A");
        String msspB = createTenant("portal-mssp-b", "Portal MSSP B");

        // MSSP A onboards its customers and generates READY EU scorecards.
        mvc.perform(post("/api/v1/mssp/eu-scorecards/pull-mapped")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk());

        // Seal those scorecards into evidence capsules so the portal has a real link status.
        mvc.perform(post("/api/v1/mssp/eu-scorecard-capsules/pull-mapped")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk());

        // A real OPEN SLA alert in the customer's own tenant — the portal must count it.
        seedOpenAlert(ACME_TENANT);

        Map<String, Object> portal = section(get("/api/v1/mssp/portal/customers"), msspA);
        assertThat(intVal(portal.get("count")))
                .as("MSSP A must see its own customer book")
                .isGreaterThanOrEqualTo(1);

        Map<String, Object> acme = items(portal).stream()
                .filter(c -> "acme-bank".equals(c.get("remoteId")))
                .findFirst()
                .orElseThrow(() -> new AssertionError("acme-bank customer missing from portal"));

        assertThat(acme.get("customerTenantId")).isEqualTo(ACME_TENANT.toString());
        assertThat(acme.get("scorecardGrade"))
                .as("grade must come from the persisted Wave 154 scorecard")
                .isNotNull();
        assertThat(dbl(acme.get("scorecardScorePercent"))).isGreaterThan(0.0);
        assertThat(acme.get("scorecardStatus")).isEqualTo("READY");
        assertThat(acme.get("readinessAvailable"))
                .as("readiness must be computed live against the customer tenant")
                .isEqualTo(true);
        assertThat(acme.get("readinessScorePercent")).isInstanceOf(Number.class);
        assertThat(acme.get("readinessGrade")).isNotNull();
        assertThat(acme.get("lastCapsuleLinkStatus"))
                .as("capsule bridge link status must be live, not a cue")
                .isEqualTo("LINKED");
        assertThat(acme.get("lastCapsuleId")).isNotNull();
        assertThat(intVal(acme.get("openSlaAlerts")))
                .as("open SLA alerts are counted in the customer tenant")
                .isEqualTo(1);
        assertThat(acme.get("articleGapCount")).isInstanceOf(Number.class);

        assertThat(map(portal.get("sources")).get("readiness"))
                .isEqualTo("EuComplianceReadinessService.readiness(customerTenantId)");

        mvc.perform(get("/api/v1/mssp/portal/summary")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspPortal.customers").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspPortal.customersWithScorecard").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspPortal.customersWithCapsuleLink").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspPortal.openSlaAlerts").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.msspPortal.avgScorePercent").value(greaterThanOrEqualTo(0.1)))
                .andExpect(jsonPath("$.msspPortal.scoped").value(true));

        // Wave 224 — unscoped summary surfaces scoped:false cue
        mvc.perform(get("/api/v1/mssp/portal/summary")
                        .header("X-API-Key", KEY))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspPortal.scoped").value(false))
                .andExpect(jsonPath("$.msspPortal.scopeCue").value(org.hamcrest.Matchers.containsString("UNSCOPED")));

        mvc.perform(get("/api/v1/mssp/portal/readiness")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspPortal.grade").exists())
                .andExpect(jsonPath("$.msspPortal.envelopeAvailable").value(true));

        // --- Wave 199 handoff
        String customerId = String.valueOf(acme.get("customerId"));
        Map<String, Object> dry = portalPost("/api/v1/mssp/portal/handoff", msspA,
                "{\"customerId\":\"" + customerId + "\"}");
        assertThat(dry.get("dryRun")).isEqualTo(true);
        assertThat(dry.get("runId")).isNull();
        assertThat(intVal(dry.get("sectionCount"))).isEqualTo(4);
        Map<String, Object> hashes = map(dry.get("sectionHashes"));
        assertThat(hashes.keySet())
                .containsExactlyInAnyOrder("articleTrace", "scorecard", "capsuleLinks", "slaAlerts");
        hashes.forEach((name, hash) -> assertThat(String.valueOf(hash))
                .as(name + " section hash must be a SHA-256 hex digest")
                .matches("[0-9a-f]{64}"));
        assertThat(String.valueOf(dry.get("manifestHash"))).matches("[0-9a-f]{64}");
        assertThat(map(dry.get("manifest")).get("format")).isEqualTo("MSSP_CUSTOMER_EVIDENCE_HANDOFF");

        Map<String, Object> live = portalPost("/api/v1/mssp/portal/handoff", msspA,
                "{\"customerId\":\"" + customerId + "\",\"dryRun\":false}");
        assertThat(live.get("dryRun")).isEqualTo(false);
        assertThat(live.get("runId")).isNotNull();
        assertThat(live.get("manifestHash"))
                .as("manifest hashing must be stable across runs")
                .isEqualTo(dry.get("manifestHash"));

        Map<String, Object> sealedRun = portalPost("/api/v1/mssp/portal/handoff", msspA,
                "{\"customerId\":\"" + customerId + "\",\"dryRun\":false,\"envelope\":true}");
        assertThat(sealedRun.get("enveloped")).isEqualTo(true);
        Map<String, Object> envelope = map(sealedRun.get("envelope"));
        assertThat(envelope.get("alg")).isEqualTo("AES-256-GCM");
        assertThat(envelope.get("tenantId"))
                .as("handoff is sealed for the customer tenant, not the MSSP tenant")
                .isEqualTo(ACME_TENANT.toString());
        assertThat(String.valueOf(envelope.get("ciphertextB64"))).isNotBlank();
        assertThat(sealedRun.get("manifest")).isNull();

        // Wave 233 — unscoped handoff fails closed
        mvc.perform(post("/api/v1/mssp/portal/handoff")
                        .header("X-API-Key", KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"customerId\":\"" + customerId + "\",\"dryRun\":true}"))
                .andExpect(status().isForbidden());

        Map<String, Object> runs = section(get("/api/v1/mssp/portal/handoffs"), msspA);
        assertThat(intVal(runs.get("count"))).isEqualTo(2);

        // --- cross-tenant negatives
        Map<String, Object> portalB = section(get("/api/v1/mssp/portal/customers"), msspB);
        assertThat(intVal(portalB.get("count")))
                .as("MSSP B must not see MSSP A's customers")
                .isZero();

        mvc.perform(get("/api/v1/mssp/portal/customers/" + customerId)
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspB))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value(org.hamcrest.Matchers.containsString("Cross-tenant access denied")));

        mvc.perform(post("/api/v1/mssp/portal/handoff")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"customerId\":\"" + customerId + "\",\"dryRun\":false}"))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/v1/mssp/portal/handoffs")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", msspB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspPortal.count").value(0));
    }

    // --- helpers ---

    private void seedOpenAlert(UUID customerTenantId) {
        EuSlaBoardAlertEntity a = new EuSlaBoardAlertEntity();
        a.setId(UUID.randomUUID());
        a.setTenantId(customerTenantId);
        a.setAlertType("CRITICAL_SLA");
        a.setStatus("OPEN");
        a.setCurrentOpenTotal(3);
        a.setDetail("lab: CVD fix overdue in customer tenant");
        a.setCreatedAt(Instant.now());
        slaAlertRepository.save(a);
    }

    private Map<String, Object> portalPost(String path, String tenantId, String body) throws Exception {
        String json = mvc.perform(post(path)
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return map(read(json).get("msspPortal"));
    }

    private Map<String, Object> section(
            org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder rb,
            String tenantId) throws Exception {
        String json = mvc.perform(rb.header("X-API-Key", KEY).header("X-Tenant-Id", tenantId))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return map(read(json).get("msspPortal"));
    }

    private Map<String, Object> read(String json) throws Exception {
        return mapper.readValue(json, new TypeReference<>() { });
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> items(Map<String, Object> s) {
        return (List<Map<String, Object>>) s.get("items");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : Map.of();
    }

    private static int intVal(Object v) {
        return v instanceof Number n ? n.intValue() : 0;
    }

    private static double dbl(Object v) {
        return v instanceof Number n ? n.doubleValue() : 0.0;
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
