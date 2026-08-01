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

import java.time.Instant;
import java.time.temporal.ChronoUnit;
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
        "spring.datasource.url=jdbc:h2:mem:policygov;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class PolicyGovernanceApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void rulesHealthValidateTestAndIgnorePreviewExpiry() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("CVE-2024-7777 in demo");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-gov-" + f.getId());
        f.setLocation("pkg:npm/demo@1.0.0");
        f.setCveId("CVE-2024-7777");
        f.setRiskScore(80);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(get("/api/v1/policies/rules/health").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ruleCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.families").isArray());

        String yaml = """
                id: sast.wave47-test
                languages: [java]
                severity: HIGH
                patterns:
                  - "Statement.execute("
                message: test
                remediation: use prepared statements
                """;
        mvc.perform(post("/api/v1/policies/rules/validate")
                        .header("X-API-Key", "test-key")
                        .contentType("text/yaml")
                        .content(yaml))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.id").value("sast.wave47-test"));

        mvc.perform(post("/api/v1/policies/rules/test")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"family\":\"sast\",\"fixture\":\"Statement.execute(\\\"x\\\" + y);\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hitCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/policies/ignores/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"kind\":\"CVE\",\"pattern\":\"CVE-2024-7777\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matchCount").value(greaterThanOrEqualTo(1)));

        Instant past = Instant.now().minus(2, ChronoUnit.DAYS);
        mvc.perform(put("/api/v1/policies/ignores")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"kind\":\"CVE\",\"pattern\":\"CVE-2024-7777\","
                                + "\"justification\":\"accepted risk for demo\","
                                + "\"scopeType\":\"GLOBAL\",\"expiresAt\":\"" + past + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expired").value(true))
                .andExpect(jsonPath("$.justification").value("accepted risk for demo"));

        mvc.perform(post("/api/v1/policies/ignores/expire-sweep")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"notify\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expired").value(greaterThanOrEqualTo(1)));
    }
}
