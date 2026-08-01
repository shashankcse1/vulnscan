package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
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
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:supplyattest;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SupplyChainAttestApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired SbomRepository sbomRepository;
    @Autowired RegistryProjectRepository registryProjectRepository;

    @Test
    void sbomFreshnessAttestationsAndCveTrend() throws Exception {
        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"maxCritical\":99,\"maxHigh\":99,\"maxSbomAgeDays\":30}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.maxSbomAgeDays").value(30));

        SbomEntity sbom = new SbomEntity();
        sbom.setId(UUID.randomUUID());
        sbom.setTarget(".");
        sbom.setFormat("CycloneDX");
        sbom.setContent("{\"bomFormat\":\"CycloneDX\",\"components\":[]}");
        sbom.setCreatedAt(Instant.now().minus(45, ChronoUnit.DAYS));
        sbomRepository.save(sbom);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        mvc.perform(post("/api/v1/analysis/policy/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + job.getId() + "\",\"target\":\".\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomStale").value(true))
                .andExpect(jsonPath("$.passed").value(false));

        FindingEntity prov = new FindingEntity();
        prov.setId(UUID.randomUUID());
        prov.setScanJob(job);
        prov.setTitle("SLSA attestation present");
        prov.setSeverity(Severity.INFO);
        prov.setCategory(FindingCategory.PROVENANCE);
        prov.setSubCategory("SLSA_ATTESTATION_PRESENT");
        prov.setStatus(FindingStatus.OPEN);
        prov.setFingerprint("prov|slsa|ok|img");
        prov.setLocation("ghcr.io/demo/app@sha256:abc");
        prov.setFirstSeen(Instant.now());
        prov.setLastSeen(Instant.now());
        findingRepository.save(prov);

        mvc.perform(get("/api/v1/supply-chain/attestations").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.slsaCueCount").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        ScanJobEntity prior = new ScanJobEntity();
        prior.setId(UUID.randomUUID());
        prior.setTargetType(ScanTargetType.REGISTRY);
        prior.setTarget("registry.local/demo");
        prior.setStatus(ScanStatus.COMPLETED);
        prior.setCreatedAt(Instant.now().minus(2, ChronoUnit.DAYS));
        prior.setFinishedAt(Instant.now().minus(2, ChronoUnit.DAYS));
        scanJobRepository.save(prior);

        ScanJobEntity current = new ScanJobEntity();
        current.setId(UUID.randomUUID());
        current.setTargetType(ScanTargetType.REGISTRY);
        current.setTarget("registry.local/demo");
        current.setStatus(ScanStatus.COMPLETED);
        current.setCreatedAt(Instant.now());
        current.setFinishedAt(Instant.now());
        scanJobRepository.save(current);

        FindingEntity hi = new FindingEntity();
        hi.setId(UUID.randomUUID());
        hi.setScanJob(current);
        hi.setTitle("CVE in image");
        hi.setSeverity(Severity.HIGH);
        hi.setCategory(FindingCategory.SCA);
        hi.setStatus(FindingStatus.OPEN);
        hi.setFingerprint("cve-hi-" + hi.getId());
        hi.setCveId("CVE-2024-4242");
        hi.setFirstSeen(Instant.now());
        hi.setLastSeen(Instant.now());
        findingRepository.save(hi);

        RegistryProjectEntity proj = new RegistryProjectEntity();
        proj.setId(UUID.randomUUID());
        proj.setName("demo");
        proj.setRegistryHost("registry.local");
        proj.setProjectPath("demo");
        proj.setPriorScanId(prior.getId());
        proj.setLastScanId(current.getId());
        proj.setCreatedAt(Instant.now());
        proj.setUpdatedAt(Instant.now());
        registryProjectRepository.save(proj);

        mvc.perform(get("/api/v1/registries/projects/" + proj.getId() + "/vulnerabilities/trend")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.delta.HIGH").value(1))
                .andExpect(jsonPath("$.cue").exists());
    }
}
