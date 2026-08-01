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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:watchsched;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class WatchScheduleOpsApiTest {

    @Autowired MockMvc mvc;
    @Autowired ScanJobRepository scanJobRepository;
    @Autowired FindingRepository findingRepository;

    @Test
    void watchlistsAndScheduleOps() throws Exception {
        MvcResult created = mvc.perform(post("/api/v1/schedules")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"cron\":\"0 0 3 * * *\",\"targetType\":\"SECRETS\",\"target\":\".\",\"options\":{}}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").exists())
                .andReturn();
        String scheduleId = com.jayway.jsonpath.JsonPath.read(created.getResponse().getContentAsString(), "$.id");

        mvc.perform(put("/api/v1/schedules/" + scheduleId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":false,\"cron\":\"0 30 4 * * *\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.cron").value("0 30 4 * * *"));

        mvc.perform(put("/api/v1/schedules/" + scheduleId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"enabled\":true}"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/schedules/" + scheduleId + "/run-now")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").exists())
                .andExpect(jsonPath("$.lastRunAt").exists());

        mvc.perform(post("/api/v1/watchlists")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"kind\":\"CVE\",\"value\":\"CVE-2024-9999\",\"note\":\"track\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kind").value("CVE"));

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
        f.setTitle("Watched CVE");
        f.setSeverity(Severity.CRITICAL);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setFingerprint("fp-watch-" + f.getId());
        f.setCveId("CVE-2024-9999");
        f.setPackageName("demo-lib");
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);

        mvc.perform(get("/api/v1/watchlists").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/watchlists/matches").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.matchCount").value(greaterThanOrEqualTo(1)));

        String wlId = com.jayway.jsonpath.JsonPath.read(
                mvc.perform(get("/api/v1/watchlists").header("X-API-Key", "test-key"))
                        .andReturn().getResponse().getContentAsString(),
                "$.items[0].id");
        mvc.perform(delete("/api/v1/watchlists/" + wlId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deleted").value(true));
    }
}
