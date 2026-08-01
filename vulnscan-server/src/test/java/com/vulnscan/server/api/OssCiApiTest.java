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
import org.springframework.test.web.servlet.MvcResult;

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
        "spring.datasource.url=jdbc:h2:mem:ossci;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssCiApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void baselinesDiffCommentsAndChannels() throws Exception {
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("ci-app");
        app.setCriticality(2);
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        ScanJobEntity baseScan = scan("base");
        FindingEntity shared = finding(baseScan, "fp-shared", Severity.MEDIUM, "Shared");
        FindingEntity onlyBase = finding(baseScan, "fp-fixed", Severity.HIGH, "Will fix");

        ScanJobEntity nextScan = scan("next");
        FindingEntity sharedWorse = finding(nextScan, "fp-shared", Severity.CRITICAL, "Shared worse");
        FindingEntity neu = finding(nextScan, "fp-new", Severity.HIGH, "Brand new");

        mvc.perform(get("/api/v1/scans/" + nextScan.getId() + "/diff")
                        .header("X-API-Key", "test-key")
                        .param("against", baseScan.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.new").value(1))
                .andExpect(jsonPath("$.fixed").value(1))
                .andExpect(jsonPath("$.regressed").value(1))
                .andExpect(jsonPath("$.cue").exists());

        MvcResult locked = mvc.perform(post("/api/v1/applications/" + app.getId() + "/baselines")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + baseScan.getId() + "\",\"name\":\"main-baseline\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingCount").value(greaterThanOrEqualTo(2)))
                .andReturn();
        String baselineId = locked.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/baselines/" + baselineId + "/compare")
                        .header("X-API-Key", "test-key")
                        .param("scanId", nextScan.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.new").value(1))
                .andExpect(jsonPath("$.regressed").value(1))
                .andExpect(jsonPath("$.passed").value(false));

        mvc.perform(post("/api/v1/findings/" + neu.getId() + "/comments")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"body\":\"Triaging in Wave 34\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.body").value("Triaging in Wave 34"));

        mvc.perform(get("/api/v1/findings/" + neu.getId() + "/activity").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activity").isArray());

        mvc.perform(post("/api/v1/notification-channels")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"ci-slack\",\"type\":\"slack\",\"url\":\"https://hooks.example/slack\",\"events\":\"digest.weekly,scan.completed\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.type").value("slack"));

        mvc.perform(get("/api/v1/notification-channels").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", org.hamcrest.Matchers.hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(post("/api/v1/digests/run").header("X-API-Key", "test-key")
                        .param("kind", "weekly")
                        .contentType("application/json")
                        .content("{\"openFindings\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.event").value("digest.weekly"));

        // silence unused warnings in some IDEs
        org.junit.jupiter.api.Assertions.assertNotNull(shared);
        org.junit.jupiter.api.Assertions.assertNotNull(onlyBase);
        org.junit.jupiter.api.Assertions.assertNotNull(sharedWorse);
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
