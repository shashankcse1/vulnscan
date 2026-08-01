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
        "spring.datasource.url=jdbc:h2:mem:licgraph77;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class LicenseGraphApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired SbomRepository sbomRepository;

    @Test
    void seedRebuildQueryAttributionExport() throws Exception {
        mvc.perform(put("/api/v1/analysis/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forbiddenLicenses\":\"GPL-3.0,SSPL-1.0\",\"allowedLicenses\":\"MIT,APACHE-2.0\"}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/licenses/graph/seed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.seeded").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.edgeCount").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/licenses/graph").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nodeCount").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.attributedTo").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.dependsOn").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/licenses/graph/query")
                        .header("X-API-Key", "test-key")
                        .param("license", "GPL-3.0")
                        .param("depth", "2"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.seedCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.nodeCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/licenses/attribution").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.items").isArray());

        mvc.perform(get("/api/v1/licenses/graph/export")
                        .header("X-API-Key", "test-key")
                        .param("format", "csv"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("package,version,licenseId")))
                .andExpect(content().string(containsString("GPL-3.0")));

        // rebuild from SBOM + findings
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        SbomEntity sbom = new SbomEntity();
        sbom.setId(UUID.randomUUID());
        sbom.setScanJobId(job.getId());
        sbom.setTarget("demo");
        sbom.setFormat("CycloneDX");
        sbom.setContent("""
                {
                  "bomFormat":"CycloneDX","specVersion":"1.5","components":[
                    {"bom-ref":"pkg:npm/acme@1.0.0","name":"acme","version":"1.0.0",
                     "purl":"pkg:npm/acme@1.0.0",
                     "licenses":[{"license":{"id":"Apache-2.0"}}]},
                    {"bom-ref":"pkg:npm/copyleft@2.0.0","name":"copyleft","version":"2.0.0",
                     "licenses":[{"license":{"id":"GPL-3.0"}}]}
                  ],
                  "dependencies":[
                    {"ref":"pkg:npm/acme@1.0.0","dependsOn":["pkg:npm/copyleft@2.0.0"]}
                  ]
                }
                """);
        sbom.setCreatedAt(Instant.now());
        sbomRepository.save(sbom);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("Denied license detected: SSPL-1.0");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.LICENSE);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("license|SSPL-1.0|extra-pkg");
        f.setSubCategory("SSPL-1.0");
        f.setPackageName("extra-pkg");
        f.setPackageVersion("9.9.9");
        f.setRiskScore(70);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/licenses/graph/rebuild")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomsParsed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.attributionEdges").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/licenses/graph/query")
                        .header("X-API-Key", "test-key")
                        .param("packageName", "acme")
                        .param("depth", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.nodeCount").value(greaterThanOrEqualTo(1)));
    }
}
