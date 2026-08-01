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

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:slsaverifier;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SlsaVerifierApiTest {

    private static final String DIGEST =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void policyVerifyBatchSubjectAndBuilders() throws Exception {
        String statement = """
                {
                  "_type":"https://in-toto.io/Statement/v0.1",
                  "predicateType":"https://slsa.dev/provenance/v1",
                  "subject":[{"name":"pkg:oci/app","digest":{"sha256":"%s"}}],
                  "predicate":{
                    "buildDefinition":{"buildType":"https://github.com/actions/workflow"},
                    "runDetails":{"builder":{"id":"https://github.com/actions/runner"}}
                  }
                }
                """.formatted(DIGEST);

        mvc.perform(get("/api/v1/supply-chain/attestations/policy").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.supportedPredicates").isArray())
                .andExpect(jsonPath("$.requireSlsaPredicate").value(true));

        mvc.perform(post("/api/v1/supply-chain/attestations/verify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "image":"ghcr.io/acme/app@sha256:%s",
                                  "requireSubjectDigest":true,
                                  "requireSlsaPredicate":true,
                                  "trustedBuilders":["https://github.com/actions/runner"],
                                  "minLevelCue":2,
                                  "attestationJson":%s
                                }
                                """.formatted(DIGEST, quoteJson(statement))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(true))
                .andExpect(jsonPath("$.parsed.slsa").value(true))
                .andExpect(jsonPath("$.parsed.builderId").value("https://github.com/actions/runner"))
                .andExpect(jsonPath("$.parsed.slsaLevelCue").value(greaterThanOrEqualTo(2)));

        String dssePayload = Base64.getEncoder().encodeToString(statement.getBytes(StandardCharsets.UTF_8));
        mvc.perform(post("/api/v1/supply-chain/attestations/policy/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "digest":"%s",
                                  "requireSubjectDigest":true,
                                  "attestationJson":{"payload":"%s","payloadType":"application/vnd.in-toto+json"}
                                }
                                """.formatted(DIGEST, dssePayload)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(true))
                .andExpect(jsonPath("$.parsed.dsseUnwrapped").value(true));

        mvc.perform(post("/api/v1/supply-chain/attestations/verify/batch")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {
                                  "requireSubjectDigest":true,
                                  "trustedBuilders":["https://github.com/actions/runner"],
                                  "items":[
                                    {"image":"ghcr.io/acme/app@sha256:%s","attestationJson":%s},
                                    {"image":"ghcr.io/acme/bad@sha256:%s","attestationJson":"{}"}
                                  ]
                                }
                                """.formatted(DIGEST, quoteJson(statement), DIGEST)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(2))
                .andExpect(jsonPath("$.failedCount").value(greaterThanOrEqualTo(1)));

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.PROVENANCE);
        job.setTarget("ghcr.io/acme/app@sha256:" + DIGEST);
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("SLSA attestation present");
        f.setDescription("predicateType=https://slsa.dev/provenance/v1 builderId=https://github.com/actions/runner buildType=workflow");
        f.setSeverity(Severity.INFO);
        f.setCategory(FindingCategory.PROVENANCE);
        f.setSubCategory("SLSA_ATTESTATION_PRESENT");
        f.setStatus(FindingStatus.OPEN);
        f.setLocation("ghcr.io/acme/app@sha256:" + DIGEST);
        f.setFingerprint("prov|slsa|ok|" + DIGEST);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(get("/api/v1/supply-chain/attestations/subjects/" + DIGEST)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/supply-chain/attestations/builders").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.builders").isArray());

        mvc.perform(get("/api/v1/supply-chain/attestations").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verifierPolicy").exists())
                .andExpect(jsonPath("$.slsaCueCount").value(greaterThanOrEqualTo(1)));
    }

    private static String quoteJson(String json) {
        return "\"" + json.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"";
    }
}
