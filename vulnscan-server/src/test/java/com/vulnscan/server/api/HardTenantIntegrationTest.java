package com.vulnscan.server.api;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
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
        "spring.datasource.url=jdbc:h2:mem:hardtenant;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class HardTenantIntegrationTest {

    @Autowired MockMvc mvc;
    @Autowired CloudAssetRepository cloudAssetRepository;
    @TempDir Path dir;

    @Test
    void findingsAndMetricsIsolateByTenant() throws Exception {
        String tenantA = createTenant("hard-a", "Hard A");
        String tenantB = createTenant("hard-b", "Hard B");

        Files.writeString(dir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);

        mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"targetType\":\"SECRETS\",\"target\":\""
                                + dir.toString().replace("\\", "\\\\") + "\",\"wait\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/findings")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))))
                .andExpect(jsonPath("$[0].tenantId").value(tenantA));

        mvc.perform(get("/api/v1/findings")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));

        mvc.perform(get("/api/v1/metrics/overview")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(tenantA))
                .andExpect(jsonPath("$.openSecrets").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/metrics/overview")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.openSecrets").value(0));
    }

    @Test
    void cnappApisIsolateAssetsByTenant() throws Exception {
        String tenantA = createTenant("cnapp-a", "CNAPP A");
        String tenantB = createTenant("cnapp-b", "CNAPP B");
        UUID idA = seedPublicEc2(UUID.fromString(tenantA), "i-tenant-a");
        seedPublicEc2(UUID.fromString(tenantB), "i-tenant-b");

        mvc.perform(get("/api/v1/cnapp/attack-paths")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(tenantA))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.paths[0].rootAssetId").value(idA.toString()));

        mvc.perform(get("/api/v1/cnapp/attack-paths")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.paths[0].rootAssetId").value(org.hamcrest.Matchers.not(idA.toString())));

        mvc.perform(get("/api/v1/inventory/graph")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assetCount").value(1));

        mvc.perform(get("/api/v1/cnapp/issues")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(tenantA))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        // Stamp agentless tags on tenant A only — summary APIs must isolate
        CloudAssetEntity stamped = cloudAssetRepository.findById(idA).orElseThrow();
        stamped.setTagsJson("{\"agentless\":true,\"agentlessFindingCount\":1}");
        stamped.setMetadataJson("{\"agentlessStub\":true}");
        cloudAssetRepository.save(stamped);

        mvc.perform(get("/api/v1/cnapp/agentless/summary")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(tenantA))
                .andExpect(jsonPath("$.assetsWithAgentless").value(1));

        mvc.perform(get("/api/v1/cnapp/agentless/summary")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assetsWithAgentless").value(0));
    }

    @Test
    void waveEndpointsIsolateOwnerCoverageAndAsmByTenant() throws Exception {
        String tenantA = createTenant("wave-a", "Wave A");
        String tenantB = createTenant("wave-b", "Wave B");
        seedPublicEc2(UUID.fromString(tenantA), "i-wave-a");
        seedPublicEc2(UUID.fromString(tenantB), "i-wave-b");

        mvc.perform(get("/api/v1/cnapp/detect/owner-coverage")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(tenantA));

        mvc.perform(get("/api/v1/cnapp/asm/ranked")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA)
                        .param("limit", "9999"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(org.hamcrest.Matchers.lessThanOrEqualTo(100)))
                .andExpect(jsonPath("$.tenantId").value(tenantA));

        mvc.perform(get("/api/v1/cnapp/identity/sod-conflicts")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantId").value(tenantB));

        mvc.perform(get("/api/v1/cnapp/board/digest")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.digest.tenantId").value(tenantA));

        mvc.perform(get("/api/v1/cnapp/hygiene/shadow-it")
                        .header("X-API-Key", "test-key")
                        .header("X-Tenant-Id", tenantA)
                        .param("limit", "99999"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(org.hamcrest.Matchers.lessThanOrEqualTo(100)));
    }

    private UUID seedPublicEc2(UUID tenantId, String externalId) {
        CloudAssetEntity a = new CloudAssetEntity();
        a.setId(UUID.randomUUID());
        a.setTenantId(tenantId);
        a.setProvider("aws");
        a.setAssetType("ec2");
        a.setExternalId(externalId);
        a.setName(externalId);
        a.setPublicExposure(true);
        a.setMetadataJson("{}");
        cloudAssetRepository.save(a);
        return a.getId();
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
