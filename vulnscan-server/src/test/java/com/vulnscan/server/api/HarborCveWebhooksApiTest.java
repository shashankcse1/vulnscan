package com.vulnscan.server.api;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.RegistryProjectEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.RegistryProjectRepository;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:harbor64;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class HarborCveWebhooksApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;
    @Autowired RegistryProjectRepository projectRepository;

    @Test
    void allowlistPreviewWebhooksAndMetrics() throws Exception {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.REGISTRY);
        job.setTarget("registry.example/lib/app:1.1");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f1 = finding(job, "CVE-2024-2222", "lodash", Severity.CRITICAL);
        FindingEntity f2 = finding(job, "CVE-2024-3333", "minimist", Severity.HIGH);
        findingRepository.save(f1);
        findingRepository.save(f2);

        RegistryProjectEntity proj = new RegistryProjectEntity();
        proj.setId(UUID.randomUUID());
        proj.setName("lib-app-64");
        proj.setRegistryHost("registry.example");
        proj.setProjectPath("lib/app");
        proj.setTags("1.1");
        proj.setLastScanId(job.getId());
        proj.setCreatedAt(Instant.now());
        proj.setUpdatedAt(Instant.now());
        projectRepository.save(proj);

        mvc.perform(put("/api/v1/registries/projects/" + proj.getId() + "/cve-allowlist")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"cveIds\":[\"CVE-2024-2222\"],\"reason\":\"tolerated\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(1));

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/cve-allowlist/preview")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowlisted").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.effectiveOpen").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/registries/projects/" + proj.getId() + "/vulnerabilities/metrics")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allowlisted").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.effectiveOpen").value(greaterThanOrEqualTo(1)));

        MvcResult wh = mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/webhooks")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"name\":\"scan-hook\",\"targetUrl\":\"https://example.com/hook\","
                                + "\"events\":\"registry.scan.completed,registry.cve.high\",\"minSeverity\":\"HIGH\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andReturn();
        String webhookId = com.jayway.jsonpath.JsonPath.read(wh.getResponse().getContentAsString(), "$.id");

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/webhooks/" + webhookId + "/test")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true));

        mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/webhooks/notify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deliveries").isArray())
                .andExpect(jsonPath("$.high").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/registries/projects/" + proj.getId() + "/webhooks")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult item = mvc.perform(post("/api/v1/registries/projects/" + proj.getId() + "/cve-allowlist/items")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"cveId\":\"CVE-2024-9999\",\"reason\":\"extra\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String itemId = com.jayway.jsonpath.JsonPath.read(item.getResponse().getContentAsString(), "$.id");

        mvc.perform(delete("/api/v1/registries/projects/" + proj.getId() + "/cve-allowlist/items/" + itemId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));

        mvc.perform(delete("/api/v1/registries/projects/" + proj.getId() + "/webhooks/" + webhookId)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }

    private FindingEntity finding(ScanJobEntity job, String cve, String pkg, Severity sev) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(cve + " in " + pkg);
        f.setSeverity(sev);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-" + cve);
        f.setCveId(cve);
        f.setPackageName(pkg);
        f.setRiskScore(70);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return f;
    }
}
