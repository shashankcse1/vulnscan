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
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:llmassist129;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class LocalLlmFixAssistApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void statusSuggestBatchApplySummaryAndRuns() throws Exception {
        mvc.perform(get("/api/v1/remediation/llm/status").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.feature").value("local-llm-fix-assist"))
                .andExpect(jsonPath("$.airGap").value(true))
                .andExpect(jsonPath("$.cue").value(notNullValue()));

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("acme/demo");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f1 = finding("lodash prototype pollution", Severity.HIGH,
                "lodash", "CVE-2024-9999", "Upgrade lodash to 4.17.21", job);
        FindingEntity f2 = finding("log4j RCE", Severity.CRITICAL,
                "log4j-core", "CVE-2021-44228", "Upgrade log4j-core to 2.17.1", job);
        findingRepository.save(f1);
        findingRepository.save(f2);

        MvcResult suggest = mvc.perform(post("/api/v1/remediation/llm/suggest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("""
                                {"findingId":"%s","forceSeed":true,"dryRun":false,
                                 "codeSnippet":"password=\\"supersecret123\\""}
                                """.formatted(f1.getId())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.suggestion").value(notNullValue()))
                .andExpect(jsonPath("$.provider", anyOf(is("SEED"), is("HEURISTIC"))))
                .andExpect(jsonPath("$.runId").value(notNullValue()))
                .andReturn();
        String runId = com.jayway.jsonpath.JsonPath.read(
                suggest.getResponse().getContentAsString(), "$.runId");

        mvc.perform(post("/api/v1/remediation/llm/suggest/batch")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"findingIds\":[\""
                                + f1.getId() + "\",\"" + f2.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items[0].suggestion").value(notNullValue()));

        mvc.perform(post("/api/v1/remediation/llm/apply")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"runId\":\"" + runId + "\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.applied").value(false))
                .andExpect(jsonPath("$.patchPlan.steps").isArray());

        mvc.perform(get("/api/v1/remediation/llm/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runs").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/remediation/llm/runs?limit=5").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/remediation/llm/cache/lookup"
                        + "?cve=CVE-2024-9999&package=lodash")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fingerprint").value("CVE-2024-9999|lodash"));
    }

    private static FindingEntity finding(String title, Severity severity, String pkg, String cve,
                                         String remediation, ScanJobEntity job) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(title);
        f.setSeverity(severity);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-" + pkg + "-" + cve);
        f.setCveId(cve);
        f.setPackageName(pkg);
        f.setEcosystem("npm");
        f.setRemediation(remediation);
        f.setRiskScore(severity == Severity.CRITICAL ? 95 : 75);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return f;
    }
}
