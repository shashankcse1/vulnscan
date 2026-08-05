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
        "spring.datasource.url=jdbc:h2:mem:cidecorate;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CiDecorateLeadApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void opaGalleryGateSarifAndMultiProviderDecorate() throws Exception {
        mvc.perform(get("/api/v1/policies/opa/gallery").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.packs[?(@.name=='ci')]").exists());

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(".");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity hi = new FindingEntity();
        hi.setId(UUID.randomUUID());
        hi.setScanJob(job);
        hi.setTitle("High finding");
        hi.setSeverity(Severity.HIGH);
        hi.setCategory(FindingCategory.SCA);
        hi.setStatus(FindingStatus.OPEN);
        hi.setFingerprint("fp-hi-" + hi.getId());
        hi.setLocation("src/App.java:12");
        hi.setFirstSeen(Instant.now());
        hi.setLastSeen(Instant.now());
        findingRepository.save(hi);

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/gate/opa?policy=ci")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policy").value("ci"))
                .andExpect(jsonPath("$.passed").value(true));

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/gate/sarif?policy=ci")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sarif.version").value("2.1.0"))
                .andExpect(jsonPath("$.annotatedFindings").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.wave").value(310))
                .andExpect(jsonPath("$.sarif.runs[0].results[1].properties.euArticleTags").isArray())
                .andExpect(jsonPath("$.sarif.runs[0].results[1].properties.euArticleTags.length()")
                        .value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/scans/" + job.getId() + "/ci/decorate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"provider\":\"bitbucket\",\"dryRun\":true,\"policy\":\"ci\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.provider").value("bitbucket"))
                .andExpect(jsonPath("$.annotations").isArray())
                .andExpect(jsonPath("$.dryRun").value(true));

        mvc.perform(post("/api/v1/scans/" + job.getId() + "/ci/decorate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"provider\":\"gitea\",\"dryRun\":true,\"policy\":\"ci\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.provider").value("gitea"))
                .andExpect(jsonPath("$.annotations").isArray());
    }
}
