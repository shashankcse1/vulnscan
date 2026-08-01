package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.RepoProvider;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RepositoryRepository;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:multirepoapr;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class MultiRepoAutoPrApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired RepositoryRepository repositoryRepository;

    @Test
    void reposDiscoverPreviewMultiAndRun() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("pkg:npm/demo");
        job.setStatus(ScanStatus.COMPLETED);
        job.setEnginesUsed("npm,maven");
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity a = finding("left-pad", "CVE-2024-5001", Severity.HIGH, job, "package.json");
        FindingEntity b = finding("junit", "CVE-2024-5002", Severity.MEDIUM, job, "pom.xml");
        findingRepository.save(a);
        findingRepository.save(b);

        RepositoryEntity repo = new RepositoryEntity();
        repo.setId(UUID.randomUUID());
        repo.setName("acme/inventory-app");
        repo.setHtmlUrl("https://github.com/acme/inventory-app");
        repo.setProvider(RepoProvider.GITHUB);
        repo.setDefaultBranch("develop");
        repositoryRepository.save(repo);

        mvc.perform(put("/api/v1/remediation/auto-prs/repos")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {"repos":[
                                  {"ownerRepo":"acme/frontend","baseBranch":"main","ecosystems":["npm"]},
                                  {"ownerRepo":"acme/backend","baseBranch":"main","ecosystems":["maven"]}
                                ]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(2))
                .andExpect(jsonPath("$.repos[0].ownerRepo").value("acme/frontend"));

        mvc.perform(get("/api/v1/remediation/auto-prs/repos").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(2));

        mvc.perform(post("/api/v1/remediation/auto-prs/repos")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ownerRepo\":\"acme/docs\",\"baseBranch\":\"main\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(3))
                .andExpect(jsonPath("$.added").value("acme/docs"));

        mvc.perform(delete("/api/v1/remediation/auto-prs/repos?ownerRepo=acme/docs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.removed").value(true))
                .andExpect(jsonPath("$.count").value(2));

        mvc.perform(post("/api/v1/remediation/auto-prs/repos/discover")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true,\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.candidates[0].ownerRepo").value("acme/inventory-app"));

        mvc.perform(put("/api/v1/remediation/auto-prs/config")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true,\"dryRun\":true,\"ecosystems\":[\"npm\",\"maven\"],\"maxPrsPerTick\":6}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.repoCount").value(2));

        mvc.perform(post("/api/v1/remediation/auto-prs/preview-multi")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.repoCount").value(2))
                .andExpect(jsonPath("$.byRepo").isArray());

        mvc.perform(post("/api/v1/remediation/auto-prs/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plannedByRepo").exists())
                .andExpect(jsonPath("$.repoCount").value(greaterThanOrEqualTo(1)));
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
