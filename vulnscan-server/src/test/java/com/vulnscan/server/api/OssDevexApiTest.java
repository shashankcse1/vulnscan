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
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossdevex;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssDevexApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void qualityGatePoliciesDifferAndRegistryEngagementTree() throws Exception {
        mvc.perform(get("/api/v1/policies/quality-gates").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policies", hasSize(greaterThanOrEqualTo(2))));

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("samples/vulnerable-app");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity high = new FindingEntity();
        high.setId(UUID.randomUUID());
        high.setScanJob(job);
        high.setTitle("High SCA");
        high.setSeverity(Severity.HIGH);
        high.setCategory(FindingCategory.SCA);
        high.setStatus(FindingStatus.OPEN);
        high.setFingerprint("fp-high-" + high.getId());
        high.setFirstSeen(Instant.now());
        high.setLastSeen(Instant.now());
        findingRepository.save(high);

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/gate").header("X-API-Key", "test-key")
                        .param("policy", "release"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(true))
                .andExpect(jsonPath("$.policy").value("release"));

        mvc.perform(get("/api/v1/scans/" + job.getId() + "/gate").header("X-API-Key", "test-key")
                        .param("policy", "strict"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.passed").value(false))
                .andExpect(jsonPath("$.failAtOrAbove").value("HIGH"));

        MvcResult project = mvc.perform(post("/api/v1/registries/projects")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"demo\",\"registryHost\":\"docker.io\",\"projectPath\":\"library/alpine\",\"tags\":\"latest\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.target").value("docker.io/library/alpine"))
                .andReturn();
        String projectId = project.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/registries/projects/" + projectId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(post("/api/v1/registries/projects/" + projectId + "/scan")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"wait\":true,\"tags\":\"latest\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").exists())
                .andExpect(jsonPath("$.status").exists());

        MvcResult eng = mvc.perform(post("/api/v1/engagements")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"title\":\"wave31-eng\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists())
                .andReturn();
        String engId = eng.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(post("/api/v1/engagements/" + engId + "/tests")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + job.getId() + "\",\"name\":\"CODE import\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").value(job.getId().toString()));

        mvc.perform(post("/api/v1/engagements/" + engId + "/endpoints")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"host\":\"api.example\",\"path\":\"/v1/login\",\"method\":\"POST\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.path").value("/v1/login"));

        mvc.perform(get("/api/v1/engagements/" + engId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tests", hasSize(greaterThanOrEqualTo(1))))
                .andExpect(jsonPath("$.endpoints", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/engagements/" + engId + "/tree").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists());
    }
}
