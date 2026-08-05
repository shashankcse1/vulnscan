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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossprogops;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssProgramOpsApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void autoPrConfigLicensesDigestsAndDiffBaseScan() throws Exception {
        mvc.perform(put("/api/v1/remediation/auto-prs/config")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true,\"dryRun\":true,\"maxPrsPerTick\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.dryRun").value(true));

        mvc.perform(get("/api/v1/remediation/auto-prs/status").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(post("/api/v1/remediation/auto-prs/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ok").value(true));

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);
        FindingEntity lic = new FindingEntity();
        lic.setId(UUID.randomUUID());
        lic.setScanJob(job);
        lic.setTitle("Denied license detected: GPL-3.0");
        lic.setSeverity(Severity.HIGH);
        lic.setCategory(FindingCategory.LICENSE);
        lic.setSubCategory("LICENSE_DENIED");
        lic.setStatus(FindingStatus.OPEN);
        lic.setFingerprint("license|GPL-3.0|LICENSE");
        lic.setLocation("LICENSE");
        lic.setFirstSeen(Instant.now());
        lic.setLastSeen(Instant.now());
        findingRepository.save(lic);

        mvc.perform(get("/api/v1/licenses").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"allowedLicenses\":\"MIT,APACHE-2.0\",\"forbiddenLicenses\":\"GPL-3.0\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowedLicenses").value("MIT,APACHE-2.0"));

        mvc.perform(get("/api/v1/digests/status").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists());

        // Wave 270/291 — continuous weekly digest embeds EU week-ops close hint + close preview
        mvc.perform(post("/api/v1/digests/run-scheduled")
                        .param("kind", "weekly")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euWeekOps.weekOpsCloseHint")
                        .value("POST /api/v1/compliance/eu/path/week-ops-close"))
                .andExpect(jsonPath("$.euWeekOps.wave").value(org.hamcrest.Matchers.greaterThanOrEqualTo(274)))
                .andExpect(jsonPath("$.weekOpsClosePreview.dryRun").value(true))
                .andExpect(jsonPath("$.weekOpsClosePreview.cue").value("SCHEDULED_WEEK_OPS_LITE"))
                .andExpect(jsonPath("$.counselGapBrief.gapCount").exists())
                .andExpect(jsonPath("$.sarifMergeSummary.itemCount").exists())
                .andExpect(jsonPath("$.sarifMergeSummary.taggedCount").exists())
                .andExpect(jsonPath("$.euEvidenceGateSummary.gapCount").exists())
                .andExpect(jsonPath("$.euEvidenceGateSummary.passed").exists());

        // CODE scan with changedFiles filter (no git required)
        mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"targetType\":\"CODE\",\"target\":\".\",\"wait\":true,"
                                + "\"options\":{\"changedFiles\":\"README.md\",\"includeSecrets\":\"false\","
                                + "\"semgrep\":\"false\",\"trivy\":\"false\",\"osv\":\"false\","
                                + "\"reachability\":\"false\"}}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists());
    }
}
