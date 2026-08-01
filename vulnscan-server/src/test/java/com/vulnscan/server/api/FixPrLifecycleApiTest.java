package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:fixpr60;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class FixPrLifecycleApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void registerSyncCloseAndPersistedHistory() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("https://github.com/acme/lifecycle-demo");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("CVE in lodash");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-lifecycle-1");
        f.setPackageName("lodash");
        f.setPackageVersion("4.17.20");
        f.setRiskScore(70);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(put("/api/v1/remediation/auto-prs/config")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true,\"dryRun\":true,\"maxPrsPerTick\":3,\"ownerRepo\":\"acme/lifecycle-demo\"}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/remediation/auto-prs/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.lifecycleRunId").exists());

        mvc.perform(get("/api/v1/remediation/auto-prs/history").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.source").value("db"));

        mvc.perform(get("/api/v1/remediation/auto-prs/runs").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult reg = mvc.perform(post("/api/v1/remediation/auto-prs/prs")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "ownerRepo":"acme/lifecycle-demo",
                                  "branch":"vulnscan/fix-test",
                                  "baseBranch":"main",
                                  "prUrl":"https://github.com/acme/lifecycle-demo/pull/7",
                                  "prNumber":7,
                                  "state":"OPEN",
                                  "dryRun":false,
                                  "scanId":"%s",
                                  "findingIds":["%s"]
                                }
                                """.formatted(job.getId(), f.getId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("OPEN"))
                .andExpect(jsonPath("$.prNumber").value(7))
                .andReturn();
        String prId = reg.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(post("/api/v1/remediation/auto-prs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceState\":\"MERGED\",\"limit\":20}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updated").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/remediation/auto-prs/prs/" + prId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("MERGED"));

        mvc.perform(post("/api/v1/remediation/auto-prs/prs/" + prId + "/close-findings")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.wouldClose").value(greaterThanOrEqualTo(1)));

        FindingEntity updated = findingRepository.findById(f.getId()).orElseThrow();
        org.junit.jupiter.api.Assertions.assertEquals(FindingStatus.FIXED, updated.getStatus());

        mvc.perform(get("/api/v1/remediation/auto-prs/lifecycle").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.prCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.byState.MERGED").value(greaterThanOrEqualTo(1)));
    }
}
