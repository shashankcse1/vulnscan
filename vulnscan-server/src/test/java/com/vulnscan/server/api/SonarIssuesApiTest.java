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

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:sonar74;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SonarIssuesApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void syncConfirmResolveReopenLinkAndSummary() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("acme/demo");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("NullPointerException risk");
        f.setSeverity(Severity.MEDIUM);
        f.setCategory(FindingCategory.SAST);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-sonar-74");
        f.setSubCategory("builtin:npe");
        f.setLocation("src/main/java/com/acme/UserService.java:64");
        f.setLanguage("JAVA");
        f.setRawTool("builtin-sast");
        f.setRiskScore(70);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/ci/sonar-issues/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"projectKey\":\"acme/demo\",\"limit\":6}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        MvcResult listed = mvc.perform(get("/api/v1/ci/sonar-issues?status=OPEN&limit=10")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(6)))
                .andReturn();

        String issueId = null;
        for (Object raw : (Iterable<?>) com.jayway.jsonpath.JsonPath.read(
                listed.getResponse().getContentAsString(), "$.items")) {
            java.util.Map<?, ?> item = (java.util.Map<?, ?>) raw;
            if ("java:S2259".equals(String.valueOf(item.get("ruleKey")))) {
                issueId = String.valueOf(item.get("id"));
                break;
            }
        }
        if (issueId == null) {
            issueId = com.jayway.jsonpath.JsonPath.read(
                    listed.getResponse().getContentAsString(), "$.items[0].id");
        }

        mvc.perform(post("/api/v1/ci/sonar-issues/" + issueId + "/confirm")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CONFIRMED"));

        mvc.perform(post("/api/v1/ci/sonar-issues/" + issueId + "/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"resolution\":\"FALSE_POSITIVE\",\"comment\":\"Wave 74 test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"))
                .andExpect(jsonPath("$.resolution").value("FALSE_POSITIVE"));

        mvc.perform(post("/api/v1/ci/sonar-issues/" + issueId + "/reopen")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("REOPENED"));

        mvc.perform(post("/api/v1/ci/sonar-issues/" + issueId + "/link-findings")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matchedCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/ci/sonar-issues/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(greaterThanOrEqualTo(6)))
                .andExpect(jsonPath("$.open").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/sonar-issues/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"fromFindings\":true,\"projectKey\":\"acme/demo\",\"limit\":10}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("fromFindings"))
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(1)));
    }
}
