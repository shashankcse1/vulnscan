package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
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

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:softtenant;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class SoftTenantIntegrationTest {

    @Autowired MockMvc mvc;
    @TempDir Path dir;

    @Test
    void apiKeyStampsFiltersAndGatesCrossTenant() throws Exception {
        String tenantA = createTenant("bu-a", "BU A");
        String tenantB = createTenant("bu-b", "BU B");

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
                .andExpect(jsonPath("$.tenantId").value(tenantA))
                .andExpect(jsonPath("$.findingCount").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)))
                .andReturn();
        String scanId = scan.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/scans/" + scanId).header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingCount").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)));

        mvc.perform(get("/api/v1/scans/" + scanId)
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isNotFound());

        mvc.perform(post("/api/v1/scans/" + scanId + "/fix-pr")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"ownerRepo\":\"acme/demo\",\"dryRun\":true}"))
                .andExpect(status().isBadRequest());

        mvc.perform(get("/api/v1/scanners")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", "00000000-0000-0000-0000-000000000099"))
                .andExpect(status().isBadRequest());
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
