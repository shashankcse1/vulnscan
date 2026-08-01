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
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:engep62;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EngagementEndpointFindingsApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void bindDeriveReportAndUnbind() throws Exception {
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName("dd-ep-app");
        app.setCriticality(2);
        applicationRepository.save(app);

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.WEB_APP);
        job.setTarget("https://api.example.com");
        job.setStatus(ScanStatus.COMPLETED);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f1 = finding(job, "fp-ep-1", "XSS on login",
                "https://api.example.com/login", FindingCategory.DAST);
        FindingEntity f2 = finding(job, "fp-ep-2", "SQLi on login",
                "https://api.example.com/login", FindingCategory.DAST);
        FindingEntity f3 = finding(job, "fp-ep-3", "Open API",
                "https://api.example.com/api/v1/users", FindingCategory.DAST);

        MvcResult eng = mvc.perform(post("/api/v1/engagements")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"title\":\"DD Wave62\",\"applicationId\":\"" + app.getId() + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String engId = com.jayway.jsonpath.JsonPath.read(eng.getResponse().getContentAsString(), "$.id");

        MvcResult derived = mvc.perform(post("/api/v1/engagements/" + engId + "/endpoints/derive")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + job.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.created").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.bound").value(greaterThanOrEqualTo(3)))
                .andReturn();

        String epLoginId = null;
        var endpoints = com.jayway.jsonpath.JsonPath.read(derived.getResponse().getContentAsString(), "$.endpoints");
        for (Object raw : (Iterable<?>) endpoints) {
            String path = String.valueOf(((java.util.Map<?, ?>) raw).get("path"));
            if ("/login".equals(path)) {
                epLoginId = String.valueOf(((java.util.Map<?, ?>) raw).get("id"));
                break;
            }
        }
        if (epLoginId == null) {
            epLoginId = com.jayway.jsonpath.JsonPath.read(
                    derived.getResponse().getContentAsString(), "$.endpoints[0].id");
        }

        mvc.perform(get("/api/v1/engagements/" + engId + "/endpoints/" + epLoginId + "/findings")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalBound").value(greaterThanOrEqualTo(2)));

        mvc.perform(post("/api/v1/engagements/" + engId + "/endpoints/" + epLoginId + "/bind-from-scan")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"scanId\":\"" + job.getId() + "\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matched").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.dryRun").value(true));

        mvc.perform(get("/api/v1/engagements/" + engId + "/findings/report?format=json")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.endpointBindings").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/engagements/" + engId + "/findings/report?format=csv")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("findingId,title")));

        mvc.perform(get("/api/v1/engagements/" + engId + "/tree").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.endpointFindingBindings").value(greaterThanOrEqualTo(3)));

        mvc.perform(delete("/api/v1/engagements/" + engId + "/endpoints/" + epLoginId + "/findings/" + f1.getId())
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.unbound").value(true));

        // f2 and f3 still bound somewhere; manual bind of f3 to login if needed
        mvc.perform(post("/api/v1/engagements/" + engId + "/endpoints/" + epLoginId + "/findings")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"findingIds\":[\"" + f3.getId() + "\"]}"))
                .andExpect(status().isOk());
    }

    private FindingEntity finding(ScanJobEntity job, String fp, String title,
                                  String location, FindingCategory category) {
        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTitle(title);
        f.setSeverity(Severity.HIGH);
        f.setCategory(category);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint(fp);
        f.setLocation(location);
        f.setRiskScore(60);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        return findingRepository.save(f);
    }
}
