package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.ApplicationRepository;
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
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:osslead;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssLeadershipApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired SbomRepository sbomRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void apiTokensPortfolioEngagements() throws Exception {
        MvcResult created = mvc.perform(post("/api/v1/api-tokens")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"ci\",\"role\":\"ANALYST\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").exists())
                .andExpect(jsonPath("$.prefix").exists())
                .andExpect(jsonPath("$.cue").exists())
                .andReturn();
        String body = created.getResponse().getContentAsString();
        String token = body.replaceAll("(?s).*\"token\"\\s*:\\s*\"([^\"]+)\".*", "$1");
        String tokenId = body.replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/portfolio").header("X-API-Key", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projectCount").exists())
                .andExpect(jsonPath("$.cue").exists());

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("payments-api");
        app.setOwners("sec-team");
        app.setCriticality(1);
        app.setTags("prod,pci");
        app.setRiskScore(42);
        app.setCreatedAt(Instant.now());
        applicationRepository.save(app);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.SBOM);
        job.setTarget("samples/vulnerable-app");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        SbomEntity sbom = new SbomEntity();
        sbom.setId(UUID.randomUUID());
        sbom.setScanJobId(job.getId());
        sbom.setTarget("samples/vulnerable-app");
        sbom.setFormat("CycloneDX");
        sbom.setContent("{\"bomFormat\":\"CycloneDX\",\"components\":[{\"name\":\"lodash\",\"version\":\"4.17.20\"}]}");
        sbom.setCreatedAt(Instant.now());
        sbomRepository.save(sbom);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("lodash CVE");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-lodash");
        f.setPackageName("lodash");
        f.setPackageVersion("4.17.20");
        f.setCveId("CVE-2021-23337");
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/applications/" + app.getId() + "/sboms/" + sbom.getId())
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.linked").value(true));

        mvc.perform(get("/api/v1/portfolio").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projectCount").value(1))
                .andExpect(jsonPath("$.sbomCount").value(1));

        mvc.perform(get("/api/v1/portfolio/components").header("X-API-Key", "test-key").param("q", "lodash"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.components", hasSize(org.hamcrest.Matchers.greaterThanOrEqualTo(1))));

        mvc.perform(post("/api/v1/engagements")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"title\":\"Q3 pentest\",\"applicationId\":\"" + app.getId() + "\",\"findingIds\":[\"" + f.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.applicationId").value(app.getId().toString()))
                .andExpect(jsonPath("$.findingCount").value(1))
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/engagements").header("X-API-Key", "test-key")
                        .param("applicationId", app.getId().toString()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)));

        mvc.perform(post("/api/v1/api-tokens/" + tokenId + "/rotate")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").exists());

        mvc.perform(delete("/api/v1/api-tokens/" + tokenId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.revoked").value(true));
    }
}
