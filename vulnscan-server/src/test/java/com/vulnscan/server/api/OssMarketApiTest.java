package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.SbomRepository;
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
        "spring.datasource.url=jdbc:h2:mem:ossmarket;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssMarketApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired SbomRepository sbomRepository;

    @Test
    void queryAssignRulesSbomDiffAndLicenseEpssPolicy() throws Exception {
        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"maxCritical\":0,\"forbiddenLicenses\":\"GPL-3.0\",\"blockEpssAbove\":0.5}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.forbiddenLicenses").value("GPL-3.0"));

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("market");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity lic = finding("lic", job, Severity.HIGH, FindingCategory.LICENSE, "Denied license detected: GPL-3.0");
        lic.setSubCategory("LICENSE_DENIED");
        findingRepository.save(lic);
        FindingEntity epss = finding("epss", job, Severity.MEDIUM, FindingCategory.SCA, "High EPSS");
        epss.setEpss(0.9);
        findingRepository.save(epss);
        FindingEntity crit = finding("crit", job, Severity.CRITICAL, FindingCategory.SCA, "Crit unassigned");
        crit.setKev(true);
        findingRepository.save(crit);

        mvc.perform(post("/api/v1/analysis/policy/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + job.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.licenseHits").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.epssHits").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/findings")
                        .header("X-API-Key", "test-key")
                        .param("q", "severity:CRITICAL kev:true")
                        .param("envelope", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/policies/assign-rules")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"crit\",\"matchSeverity\":\"CRITICAL\",\"matchUnassigned\":true,\"assignee\":\"sec-oncall\",\"priority\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignee").value("sec-oncall"));

        mvc.perform(post("/api/v1/cnapp/program/auto-triage/apply")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.planned").value(greaterThanOrEqualTo(1)));

        SbomEntity a = sbom("a@1", "{\"components\":[{\"name\":\"left-pad\",\"version\":\"1.0.0\"},{\"name\":\"lodash\",\"version\":\"4.17.20\"}]}");
        SbomEntity b = sbom("b@1", "{\"components\":[{\"name\":\"left-pad\",\"version\":\"1.0.1\"},{\"name\":\"react\",\"version\":\"18.0.0\"}]}");

        mvc.perform(get("/api/v1/sboms/" + a.getId() + "/diff")
                        .header("X-API-Key", "test-key")
                        .param("against", b.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.added").value(1))
                .andExpect(jsonPath("$.removed").value(1))
                .andExpect(jsonPath("$.upgraded").value(1))
                .andExpect(jsonPath("$.cue").exists());
    }

    private FindingEntity finding(String fp, ScanJobEntity job, Severity sev, FindingCategory cat, String title) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(title);
        f.setSeverity(sev);
        f.setCategory(cat);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-" + fp);
        f.setRiskScore(sev.getWeight());
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return findingRepository.save(f);
    }

    private SbomEntity sbom(String target, String content) {
        SbomEntity s = new SbomEntity();
        s.setId(UUID.randomUUID());
        s.setTarget(target);
        s.setFormat("CycloneDX");
        s.setContent(content);
        s.setCreatedAt(Instant.now());
        return sbomRepository.save(s);
    }
}
