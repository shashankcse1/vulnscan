package com.vulnscan.server.api;

import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.entity.TenantEntity;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.core.repository.TenantRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:enttrust;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.suppressions.require-approval=true",
        "vulnscan.retention.findings-days=30",
        "vulnscan.builtin.license-policy="
})
class EnterpriseTrustApiTest {

    @Autowired MockMvc mvc;
    @Autowired SuppressionRepository suppressionRepository;
    @Autowired TenantRepository tenantRepository;

    @Test
    void dualControlRetentionAccessAndExport() throws Exception {
        mvc.perform(get("/api/v1/admin/access-controls").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.suppressionDualControl").value(true))
                .andExpect(jsonPath("$.retention.findingsDays").value(30));

        mvc.perform(post("/api/v1/suppressions")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"fingerprint\":\"fp-dual\",\"reason\":\"board risk\",\"reasonCode\":\"ACCEPTED_RISK\",\"ticket\":\"JIRA-1\",\"createdBy\":\"analyst-a\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PENDING"));

        SuppressionEntity pending = suppressionRepository.findByFingerprint("fp-dual").orElseThrow();
        mvc.perform(post("/api/v1/suppressions/" + pending.getId() + "/approve")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));

        // maker-checker: same creator cannot approve when subject matches createdBy
        SuppressionEntity again = new SuppressionEntity();
        again.setId(UUID.randomUUID());
        again.setFingerprint("fp-self");
        again.setReason("x");
        again.setReasonCode(WaiverReasonCode.FALSE_POSITIVE);
        again.setStatus("PENDING");
        again.setCreatedBy("api-key");
        again.setCreatedAt(Instant.now());
        suppressionRepository.save(again);
        mvc.perform(post("/api/v1/suppressions/" + again.getId() + "/approve")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isBadRequest());

        mvc.perform(post("/api/v1/admin/retention/purge").header("X-API-Key", "test-key").param("dryRun", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true));

        TenantEntity t = new TenantEntity();
        t.setId(UUID.randomUUID());
        t.setSlug("acme");
        t.setName("Acme");
        tenantRepository.save(t);

        mvc.perform(get("/api/v1/tenants/" + t.getId() + "/export").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("\"type\":\"tenant\"")));
    }
}
