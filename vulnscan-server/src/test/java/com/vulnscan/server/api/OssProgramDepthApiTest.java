package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.repository.SuppressionRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossprogdepth;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class OssProgramDepthApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired SuppressionRepository suppressionRepository;

    @Test
    void wave40ProgramDepthApis() throws Exception {
        mvc.perform(put("/api/v1/remediation/auto-prs/config")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true,\"dryRun\":true,\"ecosystems\":[\"npm\",\"maven\",\"pip\"],\"maxPrsPerTick\":6}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ecosystems[0]").value("npm"));

        mvc.perform(post("/api/v1/remediation/auto-prs/run")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.plannedByEcosystem").exists());

        mvc.perform(put("/api/v1/cnapp/sla/policy")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"defaults\":{\"CRITICAL\":5,\"HIGH\":14,\"MEDIUM\":60,\"LOW\":120,\"INFO\":365}}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("database"));

        mvc.perform(get("/api/v1/cnapp/sla/policy").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.defaults.CRITICAL").value(5));

        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("wave40-app");
        app.setRiskScore(10);
        applicationRepository.save(app);

        mvc.perform(get("/api/v1/portfolio/health").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.projectCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/portfolio/" + app.getId() + "/health").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.grade").exists());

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
        f.setTitle("Test CVE");
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-wave40-" + f.getId());
        f.setLocation("pom.xml");
        f.setCveId("CVE-2024-0001");
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(post("/api/v1/integrations/defectdojo/export")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + job.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/findings/" + f.getId() + "/retest")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").exists());

        SuppressionEntity s = new SuppressionEntity();
        s.setId(UUID.randomUUID());
        s.setFingerprint("fp-expired-wave40");
        s.setReason("accepted");
        s.setStatus("APPROVED");
        s.setExpiresOn(Instant.now().minus(1, ChronoUnit.DAYS));
        s.setCreatedAt(Instant.now().minus(10, ChronoUnit.DAYS));
        s.setCreatedBy("test");
        suppressionRepository.save(s);

        mvc.perform(post("/api/v1/suppressions/" + s.getId() + "/renew")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"expiresOn\":\"" + Instant.now().plus(30, ChronoUnit.DAYS) + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expiresOn").exists());

        SuppressionEntity s2 = new SuppressionEntity();
        s2.setId(UUID.randomUUID());
        s2.setFingerprint("fp-sweep-wave40");
        s2.setReason("accepted");
        s2.setStatus("APPROVED");
        s2.setExpiresOn(Instant.now().minus(2, ChronoUnit.HOURS));
        s2.setCreatedAt(Instant.now().minus(5, ChronoUnit.DAYS));
        s2.setCreatedBy("test");
        suppressionRepository.save(s2);

        mvc.perform(post("/api/v1/exceptions/expire-sweep")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.expired").value(greaterThanOrEqualTo(1)));
    }
}
