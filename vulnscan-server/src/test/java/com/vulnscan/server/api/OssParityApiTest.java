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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossparity;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssParityApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void reimportMergeAndSpdxAndSuppressionDelete() throws Exception {
        ScanJobEntity against = scan("against");
        ScanJobEntity current = scan("current");
        finding(against, "shared-fp", FindingStatus.ACCEPTED, "owner");
        finding(against, "gone-fp", FindingStatus.OPEN, null);
        finding(current, "shared-fp", FindingStatus.OPEN, null);
        finding(current, "new-fp", FindingStatus.OPEN, null);

        mvc.perform(post("/api/v1/scans/" + current.getId() + "/reimport-merge")
                        .header("X-API-Key", "test-key")
                        .param("against", against.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fixed").value(1))
                .andExpect(jsonPath("$.preservedTriage").value(1))
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/scans/" + current.getId() + "/report")
                        .header("X-API-Key", "test-key")
                        .param("format", "spdx"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.spdxVersion").value("SPDX-2.3"));

        mvc.perform(post("/api/v1/suppressions")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"fingerprint\":\"fp-oss-del\",\"reason\":\"false positive\",\"reasonCode\":\"FALSE_POSITIVE\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists());

        mvc.perform(delete("/api/v1/suppressions")
                        .header("X-API-Key", "test-key")
                        .param("fingerprint", "fp-oss-del"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }

    private ScanJobEntity scan(String target) {
        ScanJobEntity j = new ScanJobEntity();
        j.setId(UUID.randomUUID());
        j.setTargetType(ScanTargetType.IMPORT);
        j.setTarget(target);
        j.setStatus(ScanStatus.COMPLETED);
        j.setCreatedAt(Instant.now());
        j.setFinishedAt(Instant.now());
        return scanJobRepository.save(j);
    }

    private void finding(ScanJobEntity job, String fp, FindingStatus status, String assignee) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(fp);
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(status);
        f.setFingerprint(fp);
        f.setAssignee(assignee);
        f.setPackageName("pkg-" + fp);
        f.setPackageVersion("1.0.0");
        f.setCveId("CVE-2024-0001");
        f.setFirstSeen(Instant.parse("2020-01-01T00:00:00Z"));
        f.setLastSeen(Instant.parse("2020-01-01T00:00:00Z"));
        findingRepository.save(f);
    }
}
