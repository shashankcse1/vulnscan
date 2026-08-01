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
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossprogram;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssProgramApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void gatePoliciesVexCsvBulkMerge() throws Exception {
        mvc.perform(get("/api/v1/policies/quality-gates").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policies", hasSize(greaterThanOrEqualTo(2))));

        ScanJobEntity job = scan("gate-target");
        finding(job, "fp-secret", Severity.HIGH, FindingCategory.SECRET, FindingStatus.OPEN);
        finding(job, "fp-dup-a", Severity.MEDIUM, FindingCategory.SCA, FindingStatus.OPEN);
        FindingEntity keep = finding(job, "fp-dup", Severity.HIGH, FindingCategory.SCA, FindingStatus.OPEN);
        finding(job, "fp-dup", Severity.HIGH, FindingCategory.SCA, FindingStatus.OPEN);

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/gate")
                        .header("X-API-Key", "test-key")
                        .param("policy", "release"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.policy").value("release"));

        mvc.perform(get("/api/v1/findings/export.csv").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("fingerprint")));

        mvc.perform(get("/api/v1/findings/duplicates").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.duplicates", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(post("/api/v1/findings/merge")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"fingerprint\":\"fp-dup\",\"keepId\":\"" + keep.getId() + "\",\"othersStatus\":\"FIXED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.merged").value(1));

        mvc.perform(post("/api/v1/findings/bulk-status")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ids\":[\"" + keep.getId() + "\"],\"status\":\"ACCEPTED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updated").value(1));

        mvc.perform(get("/api/v1/vex").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.statements").exists())
                .andExpect(jsonPath("$['@context']").value("https://openvex.dev/ns/v0.2.0"));

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/report")
                        .header("X-API-Key", "test-key")
                        .param("format", "openvex"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.statements").exists());
    }

    private ScanJobEntity scan(String target) {
        ScanJobEntity j = new ScanJobEntity();
        j.setId(UUID.randomUUID());
        j.setTargetType(ScanTargetType.CODE);
        j.setTarget(target);
        j.setStatus(ScanStatus.COMPLETED);
        j.setCreatedAt(Instant.now());
        j.setFinishedAt(Instant.now());
        return scanJobRepository.save(j);
    }

    private FindingEntity finding(ScanJobEntity job, String fp, Severity sev,
                                  FindingCategory cat, FindingStatus status) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(fp);
        f.setSeverity(sev);
        f.setCategory(cat);
        f.setStatus(status);
        f.setFingerprint(fp);
        f.setPackageName("pkg-" + fp);
        f.setPackageVersion("1.0.0");
        f.setCveId("CVE-2024-" + Math.abs(fp.hashCode() % 10000));
        f.setRiskScore(sev == Severity.CRITICAL ? 95 : sev == Severity.HIGH ? 80 : 50);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return findingRepository.save(f);
    }
}
