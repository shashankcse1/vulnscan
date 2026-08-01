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
        "spring.datasource.url=jdbc:h2:mem:sarifpush;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SarifPushApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void statusPreviewBundleAndPushDryRun() throws Exception {
        mvc.perform(get("/api/v1/ci/sarif/status").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.api").exists())
                .andExpect(jsonPath("$.cue").exists());

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity crit = new FindingEntity();
        crit.setId(UUID.randomUUID());
        crit.setScanJob(job);
        crit.setTitle("Critical finding");
        crit.setSeverity(Severity.CRITICAL);
        crit.setCategory(FindingCategory.SCA);
        crit.setStatus(FindingStatus.OPEN);
        crit.setFingerprint("fp-crit-" + crit.getId());
        crit.setLocation("pom.xml:1");
        crit.setFirstSeen(Instant.now());
        crit.setLastSeen(Instant.now());
        findingRepository.save(crit);

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/sarif/preview?policy=release")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").value(job.getId().toString()))
                .andExpect(jsonPath("$.findingsResultCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.gateResultCount").value(greaterThanOrEqualTo(0)));

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/sarif/bundle?policy=ci")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.preferred").value("gate"))
                .andExpect(jsonPath("$.gateSarif").exists());

        mvc.perform(post("/api/v1/scans/" + job.getId() + "/sarif/push")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"source\":\"gate\",\"policy\":\"release\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.pushed").value(false))
                .andExpect(jsonPath("$.resultCount").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.payloadPreview").exists());

        mvc.perform(post("/api/v1/scans/" + job.getId() + "/sarif/push")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"source\":\"findings\",\"policy\":\"release\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("findings"))
                .andExpect(jsonPath("$.resultCount").value(greaterThanOrEqualTo(1)));
    }
}
