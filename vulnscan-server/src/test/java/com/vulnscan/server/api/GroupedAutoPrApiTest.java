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
        "spring.datasource.url=jdbc:h2:mem:groupedapr;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class GroupedAutoPrApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void groupedPreviewHistoryAndConfig() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("pkg:npm/demo");
        job.setStatus(ScanStatus.COMPLETED);
        job.setEnginesUsed("npm,trivy");
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity a = finding("left-pad", "CVE-2024-1001", Severity.HIGH, job, "pkg:npm/left-pad@1.0.0");
        FindingEntity b = finding("lodash", "CVE-2024-1002", Severity.CRITICAL, job, "pkg:npm/lodash@4.0.0");
        FindingEntity c = finding("junit", "CVE-2024-2001", Severity.MEDIUM, job, "pkg:maven/junit@4.12");
        a.setKev(false);
        a.setEpss(0.1);
        b.setKev(true);
        b.setEpss(0.9);
        c.setLocation("pom.xml");
        findingRepository.save(a);
        findingRepository.save(b);
        findingRepository.save(c);

        mvc.perform(put("/api/v1/remediation/auto-prs/config")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {"enabled":true,"dryRun":true,"ecosystems":["npm","maven"],
                                 "groupRules":[
                                   {"name":"npm-prod","ecosystem":"npm","dependencyType":"production","maxMembers":10},
                                   {"name":"maven-all","ecosystem":"maven","dependencyType":"all","maxMembers":8}
                                 ]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.groupRules").isArray())
                .andExpect(jsonPath("$.groupRules[0].name").value("npm-prod"));

        mvc.perform(post("/api/v1/remediation/auto-prs/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.groupCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.groups[0].members").isArray())
                .andExpect(jsonPath("$.groups[0].gate").exists());

        mvc.perform(post("/api/v1/remediation/auto-prs/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.groups").isArray())
                .andExpect(jsonPath("$.groupCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/remediation/auto-prs/history").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items[0].status").exists());
    }

    private static FindingEntity finding(String pkg, String cve, Severity sev, ScanJobEntity job, String loc) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(cve + " in " + pkg);
        f.setSeverity(sev);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-" + pkg + "-" + cve);
        f.setLocation(loc);
        f.setPackageName(pkg);
        f.setPackageVersion("1.0.0");
        f.setCveId(cve);
        f.setRiskScore(70);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return f;
    }
}
