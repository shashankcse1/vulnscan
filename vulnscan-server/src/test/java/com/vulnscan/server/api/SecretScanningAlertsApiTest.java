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
        "spring.datasource.url=jdbc:h2:mem:secret69;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SecretScanningAlertsApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void syncResolveReopenLinkAndSummary() throws Exception {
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
        f.setTitle("Hardcoded password in .env");
        f.setSeverity(Severity.CRITICAL);
        f.setCategory(FindingCategory.SECRET);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-ss-69");
        f.setSubCategory("github_personal_access_token");
        f.setLocation(".env:3");
        f.setRawTool("gitleaks");
        f.setRiskScore(90);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/ci/secret-scanning/alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"acme/demo\",\"limit\":4}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        MvcResult listed = mvc.perform(get("/api/v1/ci/secret-scanning/alerts?state=OPEN&limit=10")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(4)))
                .andReturn();

        String alertId = null;
        for (Object raw : (Iterable<?>) com.jayway.jsonpath.JsonPath.read(
                listed.getResponse().getContentAsString(), "$.items")) {
            java.util.Map<?, ?> item = (java.util.Map<?, ?>) raw;
            if ("github_personal_access_token".equals(String.valueOf(item.get("secretType")))) {
                alertId = String.valueOf(item.get("id"));
                break;
            }
        }
        if (alertId == null) {
            alertId = com.jayway.jsonpath.JsonPath.read(
                    listed.getResponse().getContentAsString(), "$.items[0].id");
        }

        mvc.perform(get("/api/v1/ci/secret-scanning/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.open").value(greaterThanOrEqualTo(4)));

        mvc.perform(post("/api/v1/ci/secret-scanning/alerts/" + alertId + "/link-findings")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"findingIds\":[\"" + f.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matched").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/secret-scanning/alerts/" + alertId + "/resolve")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"resolution\":\"revoked\",\"resolvedComment\":\"lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("RESOLVED"))
                .andExpect(jsonPath("$.resolution").value("revoked"));

        mvc.perform(post("/api/v1/ci/secret-scanning/alerts/" + alertId + "/reopen")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("OPEN"));

        mvc.perform(get("/api/v1/ci/secret-scanning/alerts?secretType=aws_access_key_id&ownerRepo=acme/demo")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));
    }
}
