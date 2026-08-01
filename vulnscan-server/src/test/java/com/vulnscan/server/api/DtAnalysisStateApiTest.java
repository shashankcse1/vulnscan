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
        "spring.datasource.url=jdbc:h2:mem:dtstate59;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.suppressions.require-approval=false"
})
class DtAnalysisStateApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void upsertRollupApplyVexAndExport() throws Exception {
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("dt-state-app");
        app.setCriticality(3);
        app.setRiskScore(40);
        applicationRepository.save(app);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("dt-state-app/src");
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
        f.setFingerprint("fp-dt-9001");
        f.setCveId("CVE-2024-9001");
        f.setPackageName("left-pad");
        f.setPackageVersion("1.0.0");
        f.setRiskScore(90);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        MvcResult upserted = mvc.perform(put("/api/v1/portfolio/analysis/states")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "applicationId":"%s",
                                  "component":"left-pad",
                                  "version":"1.0.0",
                                  "cveId":"CVE-2024-9001",
                                  "findingId":"%s",
                                  "state":"NOT_AFFECTED",
                                  "response":"WILL_NOT_FIX",
                                  "justification":"code_not_reachable",
                                  "details":"Dead path"
                                }
                                """.formatted(app.getId(), f.getId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("NOT_AFFECTED"))
                .andExpect(jsonPath("$.bridgeReady").value(true))
                .andExpect(jsonPath("$.fingerprint").value("fp-dt-9001"))
                .andReturn();
        String analysisId = upserted.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/portfolio/analysis/states/rollup").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analyzedCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.byAnalysisState.NOT_AFFECTED").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/portfolio/analysis/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.byAnalysisState").exists())
                .andExpect(jsonPath("$.analyzedCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/portfolio/cves/CVE-2024-9001").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.byAnalysisState.NOT_AFFECTED").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/portfolio/analysis/states/" + analysisId + "/apply-vex")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.planned.reasonCode").exists())
                .andExpect(jsonPath("$.planned.openVexStatus").exists());

        mvc.perform(post("/api/v1/portfolio/analysis/states/" + analysisId + "/apply-vex")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"ticket\":\"dt-analysis-test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(false))
                .andExpect(jsonPath("$.suppression.fingerprint").value("fp-dt-9001"));

        mvc.perform(get("/api/v1/vex").param("source", "analysis").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("CVE-2024-9001")))
                .andExpect(content().string(containsString("left-pad")));

        mvc.perform(post("/api/v1/portfolio/analysis/states/bulk")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {"items":[{
                                  "applicationId":"%s",
                                  "component":"left-pad",
                                  "version":"1.0.0",
                                  "cveId":"CVE-2024-9001",
                                  "state":"IN_TRIAGE"
                                }]}
                                """.formatted(app.getId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.saved").value(1));
    }
}
