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

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:liccomp;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class LicenseComplianceApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void summaryViolationsEvaluatePackagesAndExport() throws Exception {
        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"maxCritical\":99,\"maxHigh\":99,"
                                + "\"forbiddenLicenses\":\"GPL-3.0,AGPL-3.0\","
                                + "\"allowedLicenses\":\"MIT,APACHE-2.0\"}"))
                .andExpect(status().isOk());

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity gpl = licenseFinding(job, "Denied license detected: GPL-3.0", "GPL-3.0", "left-pad");
        FindingEntity mit = licenseFinding(job, "License MIT in lodash", "MIT", "lodash");
        FindingEntity unk = licenseFinding(job, "Denied license detected: SSPL-1.0", "SSPL-1.0", "mongo-driver");
        findingRepository.save(gpl);
        findingRepository.save(mit);
        findingRepository.save(unk);

        mvc.perform(get("/api/v1/licenses/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.denied").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.licenses").isArray())
                .andExpect(jsonPath("$.risk").exists());

        mvc.perform(get("/api/v1/licenses/violations").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/licenses/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"licenses\":[\"MIT\",\"GPL-3.0\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.denied").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/licenses/packages").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.packages").isArray())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/licenses/export").header("X-API-Key", "test-key").param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("licenseId,findingCount")))
                .andExpect(content().string(containsString("GPL-3.0")));
    }

    private static FindingEntity licenseFinding(ScanJobEntity job, String title, String lic, String pkg) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(title);
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.LICENSE);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("license|" + lic + "|" + pkg);
        f.setSubCategory(lic);
        f.setPackageName(pkg);
        f.setLocation("node_modules/" + pkg);
        f.setRiskScore(60);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return f;
    }
}
