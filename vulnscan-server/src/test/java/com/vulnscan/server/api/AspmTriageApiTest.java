package com.vulnscan.server.api;

import com.vulnscan.core.domain.Exposure;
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
        "spring.datasource.url=jdbc:h2:mem:aspmtriage;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AspmTriageApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void bulkReopenRiskExplainAndAssignTemplates() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity fixed = new FindingEntity();
        fixed.setId(UUID.randomUUID());
        fixed.setScanJob(job);
        fixed.setTitle("Fixed finding");
        fixed.setSeverity(Severity.HIGH);
        fixed.setCategory(FindingCategory.SCA);
        fixed.setStatus(FindingStatus.FIXED);
        fixed.setFingerprint("fp-fixed-" + fixed.getId());
        fixed.setExposure(Exposure.PUBLIC);
        fixed.setKev(true);
        fixed.setEpss(0.9);
        fixed.setRiskScore(88);
        fixed.setAssignee("alice");
        fixed.setFirstSeen(Instant.now());
        fixed.setLastSeen(Instant.now());
        findingRepository.save(fixed);

        mvc.perform(get("/api/v1/findings/" + fixed.getId() + "/risk-explain")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recomputedRiskScore").exists())
                .andExpect(jsonPath("$.factors").isArray())
                .andExpect(jsonPath("$.formula").exists());

        mvc.perform(post("/api/v1/findings/bulk-reopen")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"ids\":[\"" + fixed.getId() + "\"],\"clearAssignee\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.updated").value(1))
                .andExpect(jsonPath("$.status").value("OPEN"));

        mvc.perform(get("/api/v1/policies/assign-rules/templates").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/policies/assign-rules/templates/kev-security")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"assignee\":\"sec-ops\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assignee").value("sec-ops"))
                .andExpect(jsonPath("$.templateId").value("kev-security"));
    }
}
