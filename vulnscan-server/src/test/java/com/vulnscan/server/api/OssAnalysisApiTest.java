package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.ApplicationRepository;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossanalysis;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssAnalysisApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void analysisIgnoresDecorateAndPortfolioVulns() throws Exception {
        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"maxCritical\":0,\"maxHigh\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxCritical").value(0));

        mvc.perform(get("/api/v1/analysis/policy").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxCritical").value(0));

        mvc.perform(put("/api/v1/policies/ignores")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"kind\":\"CVE\",\"pattern\":\"CVE-2099-0001\",\"reason\":\"test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pattern").value("CVE-2099-0001"));

        mvc.perform(get("/api/v1/policies/ignores").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("wave37");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("Crit");
        f.setSeverity(Severity.CRITICAL);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-w37");
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/scans/" + job.getId() + "/ci/decorate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"provider\":\"github\",\"opa\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.status").value("PLANNED"))
                .andExpect(jsonPath("$.summary").exists());

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave37");
        app.setCriticality(2);
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        mvc.perform(get("/api/v1/portfolio/" + app.getId() + "/vulnerabilities")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists());
    }
}
