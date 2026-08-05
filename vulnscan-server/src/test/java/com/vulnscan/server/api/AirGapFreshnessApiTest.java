package com.vulnscan.server.api;

import com.vulnscan.core.entity.AirGapDomainStateEntity;
import com.vulnscan.core.repository.AirGapDomainStateRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 187 — freshness SLA moves a verified domain from FRESH to STALE once it ages out. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:airgap187;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapFreshnessApiTest {

    @Autowired MockMvc mvc;
    @Autowired AirGapDomainStateRepository stateRepository;

    @Test
    void syncMarksDomainFreshAndAgingItFlipsToStale() throws Exception {
        mvc.perform(post("/api/v1/integrations/airgap/bundle/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"domains\":[\"kubescape\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.succeeded").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/integrations/airgap/freshness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wave").value(187))
                .andExpect(jsonPath("$.freshCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.openStaleCount").value(0))
                .andExpect(jsonPath("$.domains[?(@.domain == 'kubescape')].freshnessStatus")
                        .value(org.hamcrest.Matchers.hasItem("FRESH")))
                .andExpect(jsonPath("$.domains[?(@.domain == 'kubescape')].maxAgeDays")
                        .value(org.hamcrest.Matchers.hasItem(7)));

        List<AirGapDomainStateEntity> verified = stateRepository.findAll().stream()
                .filter(s -> s.getLastVerifiedAt() != null)
                .toList();
        assertThat(verified).isNotEmpty();
        for (AirGapDomainStateEntity state : verified) {
            state.setLastVerifiedAt(Instant.now().minus(Duration.ofDays(30)));
            stateRepository.save(state);
        }

        mvc.perform(get("/api/v1/integrations/airgap/freshness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.freshCount").value(0))
                .andExpect(jsonPath("$.openStaleCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.domains[?(@.domain == 'kubescape')].freshnessStatus")
                        .value(org.hamcrest.Matchers.hasItem("STALE")))
                .andExpect(jsonPath("$.domains[?(@.domain == 'kubescape')].ageHours")
                        .value(org.hamcrest.Matchers.hasItem(greaterThanOrEqualTo(700.0))));

        AirGapDomainStateEntity stale = stateRepository.findAll().stream()
                .filter(s -> "kubescape".equals(s.getDomain()))
                .findFirst()
                .orElseThrow();
        assertThat(stale.getFreshnessStatus()).isEqualTo("STALE");
    }
}
