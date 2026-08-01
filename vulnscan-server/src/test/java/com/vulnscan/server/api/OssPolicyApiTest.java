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
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:osspolicy;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssPolicyApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void opaRulesAndAutoPrs() throws Exception {
        mvc.perform(get("/api/v1/policies/opa").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policies").isArray())
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/policies/rules").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sast").isArray())
                .andExpect(jsonPath("$.secrets").isArray())
                .andExpect(jsonPath("$.iac").isArray());

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("github.com/acme/demo");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity secret = new FindingEntity();
        secret.setId(UUID.randomUUID());
        secret.setScanJob(job);
        secret.setTitle("Leaked key");
        secret.setSeverity(Severity.CRITICAL);
        secret.setCategory(FindingCategory.SECRET);
        secret.setStatus(FindingStatus.OPEN);
        secret.setFingerprint("fp-secret-1");
        secret.setFirstSeen(Instant.now());
        secret.setLastSeen(Instant.now());
        findingRepository.save(secret);

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/gate/opa")
                        .header("X-API-Key", "test-key")
                        .param("policy", "release"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.policy").value("release"))
                .andExpect(jsonPath("$.engine").exists())
                .andExpect(jsonPath("$.violations").isArray());

        mvc.perform(post("/api/v1/remediation/auto-prs")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"limit\":2,\"ownerRepo\":\"acme/demo\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.planned").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.cue").exists());
    }
}
