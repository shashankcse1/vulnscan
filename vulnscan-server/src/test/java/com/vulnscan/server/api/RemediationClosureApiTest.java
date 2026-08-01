package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.ApplicationRepository;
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
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:remedclosure;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class RemediationClosureApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired ApplicationRepository applicationRepository;

    @Test
    void engagementHealthRetestAndCampaignSlaNotify() throws Exception {
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("closure-app");
        app.setVersion("1.0");
        applicationRepository.save(app);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle("Closure finding");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-closure-" + f.getId());
        f.setLocation("pkg:npm/demo@1");
        f.setAssignee(null);
        f.setSlaDueAt(Instant.now().minus(1, ChronoUnit.DAYS));
        f.setSlaBreached(true);
        f.setRiskScore(75);
        f.setFirstSeen(Instant.now().minus(20, ChronoUnit.DAYS));
        f.setLastSeen(Instant.now().minus(20, ChronoUnit.DAYS));
        findingRepository.save(f);

        MvcResult created = mvc.perform(post("/api/v1/engagements")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"title\":\"Closure eng\",\"applicationId\":\"" + app.getId()
                                + "\",\"findingIds\":[\"" + f.getId() + "\"],\"assignee\":\"appsec\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists())
                .andReturn();
        String engId = com.jayway.jsonpath.JsonPath.read(created.getResponse().getContentAsString(), "$.id");

        mvc.perform(get("/api/v1/engagements/" + engId + "/health").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.grade").exists())
                .andExpect(jsonPath("$.open").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.slaBreached").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/campaigns/" + engId + "/sla").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.slaBreached").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.items").isArray())
                .andExpect(jsonPath("$.risk").value("elevated"));

        mvc.perform(post("/api/v1/campaigns/" + engId + "/notify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.digest.slaBreached").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/engagements/" + engId + "/retest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retested").value(greaterThanOrEqualTo(1)));
    }
}
