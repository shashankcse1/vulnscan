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
        "spring.datasource.url=jdbc:h2:mem:secalerts63;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SecurityAlertsApiTest {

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
        f.setTitle("lodash prototype pollution");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-lodash-63");
        f.setCveId("CVE-2024-1234");
        f.setPackageName("lodash");
        f.setEcosystem("npm");
        f.setRiskScore(70);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/remediation/security-alerts/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"ownerRepo\":\"acme/demo\",\"limit\":3}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("forceSeed"));

        MvcResult listed = mvc.perform(get("/api/v1/remediation/security-alerts?state=OPEN&limit=10")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)))
                .andReturn();
        String alertId = null;
        for (Object raw : (Iterable<?>) com.jayway.jsonpath.JsonPath.read(
                listed.getResponse().getContentAsString(), "$.items")) {
            java.util.Map<?, ?> item = (java.util.Map<?, ?>) raw;
            if ("CVE-2024-1234".equals(String.valueOf(item.get("cveId")))) {
                alertId = String.valueOf(item.get("id"));
                break;
            }
        }
        if (alertId == null) {
            alertId = com.jayway.jsonpath.JsonPath.read(
                    listed.getResponse().getContentAsString(), "$.items[0].id");
        }

        mvc.perform(get("/api/v1/remediation/security-alerts/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.open").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/remediation/security-alerts/" + alertId + "/link-findings")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"findingIds\":[\"" + f.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matched").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/remediation/security-alerts/" + alertId + "/dismiss")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dismissedReason\":\"tolerable_risk\",\"dismissedComment\":\"lab\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("DISMISSED"));

        mvc.perform(post("/api/v1/remediation/security-alerts/" + alertId + "/reopen")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("OPEN"));

        mvc.perform(get("/api/v1/remediation/security-alerts?severity=HIGH&ownerRepo=acme/demo")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));
    }
}
