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
        "spring.datasource.url=jdbc:h2:mem:gate58;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class GateHistoryDriftApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void gateHistoryAndBaselineDriftAlerts() throws Exception {
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("gate-app");
        app.setCriticality(2);
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        ScanJobEntity baseScan = scan("base");
        finding(baseScan, "fp-shared", Severity.MEDIUM, "Shared");
        finding(baseScan, "fp-fixed", Severity.HIGH, "Will fix");

        ScanJobEntity nextScan = scan("next");
        finding(nextScan, "fp-shared", Severity.CRITICAL, "Shared worse");
        finding(nextScan, "fp-new", Severity.HIGH, "Brand new");

        mvc.perform(post("/api/v1/scans/" + nextScan.getId() + "/gate/evaluations")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"policy\":\"release\",\"applicationId\":\"" + app.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").exists())
                .andExpect(jsonPath("$.applicationId").value(app.getId().toString()))
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/gate-history")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluations", org.hamcrest.Matchers.hasSize(greaterThanOrEqualTo(1))))
                .andExpect(jsonPath("$.summary.total").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/scans/" + nextScan.getId() + "/gate/history")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluations").isArray());

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/baselines")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + baseScan.getId() + "\",\"name\":\"main\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingCount").value(greaterThanOrEqualTo(2)));

        mvc.perform(put("/api/v1/applications/" + app.getId() + "/baseline-drift/alerts")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true,\"maxNew\":0,\"maxRegressed\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.configured").value(true))
                .andExpect(jsonPath("$.maxNew").value(0));

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/baseline-drift")
                        .header("X-API-Key", "test-key")
                        .param("scanId", nextScan.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.new").value(1))
                .andExpect(jsonPath("$.regressed").value(1))
                .andExpect(jsonPath("$.passed").value(false));

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/baseline-drift/check")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + nextScan.getId() + "\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.breached").value(true))
                .andExpect(jsonPath("$.status").value("BREACHED"))
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.notify.dryRun").value(true));

        mvc.perform(get("/api/v1/applications/" + app.getId() + "/baseline-drift/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.baselineCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.alert.lastStatus").value("BREACHED"));
    }

    private ScanJobEntity scan(String target) {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(target);
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        return scanJobRepository.save(job);
    }

    private FindingEntity finding(ScanJobEntity job, String fp, Severity sev, String title) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(title);
        f.setSeverity(sev);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint(fp);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return findingRepository.save(f);
    }
}
