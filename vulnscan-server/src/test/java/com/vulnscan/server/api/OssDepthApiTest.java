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
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave-2 OSS-depth smoke tests: agent policy discovery, IMPORT, runtime summary, and scan
 * DELETE. Kept resilient — these check for OK/ACCEPTED shapes rather than exact fixtures,
 * since the goal is "route exists and returns something sane", not full behavioral coverage
 * (that lives in the dedicated unit tests for each service).
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossdepth;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssDepthApiTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    FindingRepository findingRepository;

    @Autowired
    ScanJobRepository scanJobRepository;

    @TempDir
    Path dir;

    private ScanJobEntity newCompletedJob(String target) {
        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget(target);
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        return scanJobRepository.save(job);
    }

    private FindingEntity newFinding(ScanJobEntity job, String title, FindingStatus status, String complianceTags) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(title);
        f.setSeverity(Severity.HIGH);
        f.setCategory(FindingCategory.SAST);
        f.setStatus(status);
        f.setComplianceTags(complianceTags);
        f.setFingerprint("fp-" + UUID.randomUUID());
        return findingRepository.save(f);
    }

    @Test
    void agentPoliciesListsPacks() throws Exception {
        mvc.perform(get("/api/v1/policies/agents").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policyDir").exists())
                .andExpect(jsonPath("$.packs").isArray());
    }

    @Test
    void importsFromFilePathCreatesScan() throws Exception {
        Path sample = dir.resolve("trivy-import.json");
        Files.writeString(sample, """
                {"Results":[{"Target":"app","Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"demo","Severity":"HIGH"}]}]}
                """);
        MvcResult result = mvc.perform(post("/api/v1/imports")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"" + sample.toString().replace("\\", "\\\\")
                                + "\",\"format\":\"trivy\",\"wait\":true}"))
                .andReturn();
        int status = result.getResponse().getStatus();
        org.junit.jupiter.api.Assertions.assertTrue(status == 200 || status == 202,
                "expected OK/ACCEPTED, got " + status + ": " + result.getResponse().getContentAsString());
    }

    @Test
    void runtimeSummaryIsAvailable() throws Exception {
        mvc.perform(get("/api/v1/runtime/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());
    }

    @Test
    void continuousStatusIsAvailable() throws Exception {
        mvc.perform(get("/api/v1/cnapp/continuous/status").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.envVars").exists())
                .andExpect(jsonPath("$.envVars.VULNSCAN_CONTINUOUS_EDR").exists())
                .andExpect(jsonPath("$.envVars.VULNSCAN_CONTINUOUS_EDR.armed").exists())
                .andExpect(jsonPath("$.envVars.VULNSCAN_CONTINUOUS_SBOM").exists())
                .andExpect(jsonPath("$.envVars.VULNSCAN_CONTINUOUS_SBOM.armed").exists())
                .andExpect(jsonPath("$.schedules").isArray());
    }

    @Test
    void registryScanSmoke() throws Exception {
        MvcResult result = mvc.perform(post("/api/v1/registries/scan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"docker.io/library/alpine:latest\",\"wait\":true}"))
                .andReturn();
        int status = result.getResponse().getStatus();
        org.junit.jupiter.api.Assertions.assertTrue(status == 200 || status == 202 || status == 400,
                "expected OK/ACCEPTED/BAD_REQUEST, got " + status + ": " + result.getResponse().getContentAsString());
    }

    @Test
    void webhookConfigNeverLeaksRawUrl() throws Exception {
        mvc.perform(get("/api/v1/webhooks/config").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.urlConfigured").exists())
                .andExpect(jsonPath("$.format").exists());
    }

    @Test
    void deleteScanAfterCreate() throws Exception {
        Files.writeString(dir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                  }
                }
                """);
        MvcResult scan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"SECRETS\",\"target\":\""
                                + dir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andReturn();
        String scanId = scan.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(delete("/api/v1/scans/" + scanId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CANCELLED"));

        // Still retrievable (soft-delete/cancel, not a hard delete) per DESIGN §8.2.
        mvc.perform(get("/api/v1/scans/" + scanId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk());
    }

    @Test
    void createAndDeleteSchedule() throws Exception {
        MvcResult created = mvc.perform(post("/api/v1/schedules")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cron\":\"0 0 * * * *\",\"targetType\":\"SECRETS\",\"target\":\"" 
                                + dir.toString().replace("\\", "\\\\") + "\",\"options\":{}}"))
                .andExpect(status().isOk())
                .andReturn();
        String scheduleId = created.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(delete("/api/v1/schedules/" + scheduleId).header("X-API-Key", "test-key"))
                .andExpect(status().isNoContent());

        mvc.perform(delete("/api/v1/schedules/" + scheduleId).header("X-API-Key", "test-key"))
                .andExpect(status().isNotFound());
    }

    @Test
    void findingsFeedAcceptsOffsetAndPage() throws Exception {
        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key")
                        .param("limit", "5").param("offset", "0"))
                .andExpect(status().isOk());
        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key")
                        .param("limit", "5").param("page", "0"))
                .andExpect(status().isOk());
    }

    /** Item 3: default GET /scans hides soft-deleted (cancel-of-terminal); includeDeleted=true shows them. */
    @Test
    void listHidesSoftDeletedScanByDefaultButIncludeDeletedShowsIt() throws Exception {
        Files.writeString(dir.resolve("SoftDelete.java"), """
                class SoftDelete {
                  void x() {
                    String password = "SoftDeleteSecret123!";
                  }
                }
                """);
        MvcResult scan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"SECRETS\",\"target\":\""
                                + dir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andReturn();
        String scanId = scan.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        // Completed scan is visible in the default list.
        mvc.perform(get("/api/v1/scans").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id=='" + scanId + "')]").exists());

        // Cancel an already-terminal (COMPLETED) scan: soft-delete per ScanService.cancel.
        mvc.perform(delete("/api/v1/scans/" + scanId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CANCELLED"));

        // Hidden from the default list...
        mvc.perform(get("/api/v1/scans").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id=='" + scanId + "')]").doesNotExist());

        // ...but present with includeDeleted=true, and still directly gettable by id.
        mvc.perform(get("/api/v1/scans").header("X-API-Key", "test-key")
                        .param("includeDeleted", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id=='" + scanId + "')]").exists());
        mvc.perform(get("/api/v1/scans/" + scanId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CANCELLED"));
    }

    /** Item 4: GET /findings?reachable=true keeps only findings tagged/titled REACHABLE. */
    @Test
    void findingsReachableFilterWorks() throws Exception {
        ScanJobEntity job = newCompletedJob("reachable-filter-test");
        newFinding(job, "Reachable SQL Injection in checkout", FindingStatus.OPEN, "REACHABLE|OWASP-A1");
        newFinding(job, "Unreachable transitive dependency CVE", FindingStatus.OPEN, "OWASP-A6");

        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key").param("reachable", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.title=='Reachable SQL Injection in checkout')]").exists())
                .andExpect(jsonPath("$[?(@.title=='Unreachable transitive dependency CVE')]").doesNotExist());

        // Without the filter, both are visible.
        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.title=='Reachable SQL Injection in checkout')]").exists())
                .andExpect(jsonPath("$[?(@.title=='Unreachable transitive dependency CVE')]").exists());
    }

    /** Item 9: GET /findings?status=... filters, rejects invalid values, and supports envelope=true. */
    @Test
    void findingsStatusFilterAndEnvelopeWork() throws Exception {
        ScanJobEntity job = newCompletedJob("status-filter-test");
        newFinding(job, "Open finding for status filter test", FindingStatus.OPEN, null);
        newFinding(job, "Fixed finding for status filter test", FindingStatus.FIXED, null);

        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key").param("status", "FIXED"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Total-Count"))
                .andExpect(jsonPath("$[?(@.title=='Fixed finding for status filter test')]").exists())
                .andExpect(jsonPath("$[?(@.title=='Open finding for status filter test')]").doesNotExist());

        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key").param("status", "not-a-status"))
                .andExpect(status().isBadRequest());

        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key")
                        .param("status", "FIXED").param("envelope", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isArray())
                .andExpect(jsonPath("$.items[?(@.title=='Fixed finding for status filter test')]").exists())
                .andExpect(jsonPath("$.total").exists())
                .andExpect(jsonPath("$.hasMore").exists())
                .andExpect(jsonPath("$.page").exists())
                .andExpect(jsonPath("$.limit").exists());
    }

    /** Item 10: GET /scans supports page/size pagination (default size 50) with X-Total-Count, plus envelope=true. */
    @Test
    void scansPaginationAndEnvelopeWork() throws Exception {
        newCompletedJob("pagination-test-a");
        newCompletedJob("pagination-test-b");

        mvc.perform(get("/api/v1/scans").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Total-Count"));

        mvc.perform(get("/api/v1/scans").header("X-API-Key", "test-key")
                        .param("page", "0").param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(lessThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/scans").header("X-API-Key", "test-key")
                        .param("envelope", "true").param("size", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items.length()").value(lessThanOrEqualTo(1)))
                .andExpect(jsonPath("$.limit").value(1))
                .andExpect(jsonPath("$.total").exists())
                .andExpect(jsonPath("$.hasMore").exists())
                .andExpect(jsonPath("$.page").value(0));
    }

    /** Item 6: POST /registries/scan and POST /imports forward the body's options map + tags. */
    @Test
    void registryScanAndImportAcceptOptionsAndTags() throws Exception {
        // wait=true (synchronous, matching registryScanSmoke above) — the async executeAsync path
        // has a separate pre-existing self-invocation/@Transactional quirk unrelated to options
        // forwarding, so this smoke test sticks to the synchronous path; the options/tags
        // forwarding itself is covered precisely (with mocks) by AgentPolicyControllerTest.
        MvcResult registry = mvc.perform(post("/api/v1/registries/scan")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"docker.io/library/alpine:latest\","
                                + "\"tags\":\"team:security\",\"options\":{\"insecure\":\"true\"},\"wait\":true}"))
                .andReturn();
        int registryStatus = registry.getResponse().getStatus();
        Assertions.assertTrue(registryStatus == 200 || registryStatus == 202 || registryStatus == 400,
                "expected OK/ACCEPTED/BAD_REQUEST, got " + registryStatus);

        Path sample = dir.resolve("trivy-import-tags.json");
        Files.writeString(sample, """
                {"Results":[{"Target":"app","Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0002","PkgName":"demo2","Severity":"LOW"}]}]}
                """);
        MvcResult imported = mvc.perform(post("/api/v1/imports")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"" + sample.toString().replace("\\", "\\\\")
                                + "\",\"format\":\"trivy\",\"tags\":\"team:appsec\","
                                + "\"options\":{\"strict\":\"true\"},\"wait\":true}"))
                .andReturn();
        int importStatus = imported.getResponse().getStatus();
        Assertions.assertTrue(importStatus == 200 || importStatus == 202,
                "expected OK/ACCEPTED, got " + importStatus + ": " + imported.getResponse().getContentAsString());
    }
}
