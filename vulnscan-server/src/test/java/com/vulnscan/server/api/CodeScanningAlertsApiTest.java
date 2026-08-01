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
        "spring.datasource.url=jdbc:h2:mem:codescan65;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CodeScanningAlertsApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void syncDismissReopenLinkAndSummary() throws Exception {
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
        f.setTitle("SQL injection via java/sql-injection");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SAST);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-cs-65");
        f.setSubCategory("java/sql-injection");
        f.setLocation("src/main/java/App.java:42");
        f.setRiskScore(80);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/ci/code-scanning/alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"acme/demo\",\"limit\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        MvcResult listed = mvc.perform(get("/api/v1/ci/code-scanning/alerts?state=OPEN&limit=10")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)))
                .andReturn();

        String alertId = null;
        for (Object raw : (Iterable<?>) com.jayway.jsonpath.JsonPath.read(
                listed.getResponse().getContentAsString(), "$.items")) {
            java.util.Map<?, ?> item = (java.util.Map<?, ?>) raw;
            if ("java/sql-injection".equals(String.valueOf(item.get("ruleId")))) {
                alertId = String.valueOf(item.get("id"));
                break;
            }
        }
        if (alertId == null) {
            alertId = com.jayway.jsonpath.JsonPath.read(
                    listed.getResponse().getContentAsString(), "$.items[0].id");
        }

        mvc.perform(get("/api/v1/ci/code-scanning/alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.open").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/ci/code-scanning/alerts/" + alertId + "/link-findings")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"findingIds\":[\"" + f.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matched").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/ci/code-scanning/alerts/" + alertId + "/dismiss")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dismissedReason\":\"won't fix\",\"dismissedComment\":\"lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("DISMISSED"));

        mvc.perform(post("/api/v1/ci/code-scanning/alerts/" + alertId + "/reopen")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("OPEN"));

        mvc.perform(get("/api/v1/ci/code-scanning/alerts?tool=CodeQL&ownerRepo=acme/demo")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));
    }
}
