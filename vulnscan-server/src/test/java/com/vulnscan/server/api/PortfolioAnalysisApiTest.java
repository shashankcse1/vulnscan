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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:portanalysis;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class PortfolioAnalysisApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void summaryCveComponentMetricsTrendAndEvaluate() throws Exception {
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("demo-app");
        app.setCriticality(3);
        app.setRiskScore(40);
        applicationRepository.save(app);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("demo-app/src");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("CVE-2024-9001 in left-pad");
        f.setSeverity(Severity.CRITICAL);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-cve-9001");
        f.setCveId("CVE-2024-9001");
        f.setPackageName("left-pad");
        f.setPackageVersion("1.0.0");
        f.setKev(true);
        f.setEpss(0.8);
        f.setRiskScore(90);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(get("/api/v1/portfolio/analysis/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openFindings").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.uniqueCves").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.topCves").isArray());

        mvc.perform(get("/api/v1/portfolio/cves/CVE-2024-9001").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cveId").value("CVE-2024-9001"))
                .andExpect(jsonPath("$.kev").value(true))
                .andExpect(jsonPath("$.projectCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/portfolio/analysis/component-vulns?component=left-pad")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.uniqueCves").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/portfolio/" + app.getId() + "/components")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.components").isArray());

        mvc.perform(get("/api/v1/portfolio/" + app.getId() + "/vulnerabilities/metrics")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openFindings").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.kev").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/portfolio/" + app.getId() + "/vulnerabilities/snapshot")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.snapshotCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/portfolio/" + app.getId() + "/vulnerabilities/trend?days=14")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.points").isArray())
                .andExpect(jsonPath("$.snapshots").isArray());

        mvc.perform(post("/api/v1/analysis/policy/evaluate/portfolio")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"applicationId\":\"" + app.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projectCount").value(1))
                .andExpect(jsonPath("$.projects[0].applicationId").value(app.getId().toString()));
    }
}
