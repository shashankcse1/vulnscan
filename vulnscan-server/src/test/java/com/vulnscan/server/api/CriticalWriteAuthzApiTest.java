package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.server.VulnScanServerApplication;
import com.vulnscan.server.security.SsoSessionStore;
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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:criticalauthz;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class CriticalWriteAuthzApiTest {

    @Autowired MockMvc mvc;
    @Autowired SsoSessionStore sessions;
    @TempDir Path dir;

    @Test
    void viewerCannotDiscoverCorrelateOrIngestIast() throws Exception {
        String viewer = sessions.issue("viewer@example.com", Role.VIEWER, 3600);

        mvc.perform(post("/api/v1/repositories/discover")
                        .header("Authorization", "Bearer " + viewer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\".\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/repositories/discover/github")
                        .header("Authorization", "Bearer " + viewer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"org\":\"acme\"}"))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/scans/00000000-0000-0000-0000-000000000001/correlate")
                        .header("Authorization", "Bearer " + viewer))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/v1/iast/events")
                        .header("Authorization", "Bearer " + viewer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("[]"))
                .andExpect(status().isForbidden());
    }

    @Test
    void analystCanDiscoverAndIngestIast() throws Exception {
        String analyst = sessions.issue("analyst@example.com", Role.ANALYST, 3600);
        Files.createDirectories(dir.resolve(".git"));
        Files.writeString(dir.resolve("pom.xml"), "<project></project>");

        mvc.perform(post("/api/v1/repositories/discover")
                        .header("Authorization", "Bearer " + analyst)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"" + dir.toString().replace("\\", "\\\\") + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.repositoriesFound").exists());

        mvc.perform(post("/api/v1/iast/events")
                        .header("Authorization", "Bearer " + analyst)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                [{"agentId":"t","appName":"demo","eventType":"SQL_INJECTION","severity":"HIGH",
                                  "title":"sqli","location":"Dao","evidence":"OR 1=1"}]
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ingested").value(1));
    }

    @Test
    void reportAndCorrelateHonorTenantScope() throws Exception {
        String tenantA = createTenant("authz-a", "Authz A");
        String tenantB = createTenant("authz-b", "Authz B");

        Files.writeString(dir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);

        MvcResult scan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"SECRETS\",\"target\":\""
                                + dir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andReturn();
        String scanId = scan.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/scans/" + scanId + "/report")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/scans/" + scanId + "/report")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isNotFound());

        mvc.perform(get("/api/v1/scans/" + scanId + "/coverage")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isNotFound());

        mvc.perform(get("/api/v1/scans/" + scanId + "/gate")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isNotFound());

        mvc.perform(post("/api/v1/scans/" + scanId + "/correlate")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isNotFound());

        mvc.perform(post("/api/v1/scans/" + scanId + "/correlate")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("recorrelated"));
    }

    private String createTenant(String slug, String name) throws Exception {
        MvcResult tenant = mvc.perform(post("/api/v1/tenants")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"" + slug + "\",\"name\":\"" + name + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return tenant.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");
    }
}
