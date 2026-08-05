package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:firmware130;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class FirmwareSupplierSbomApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncBindMergePullMappedEvidenceAndSummary() throws Exception {
        mvc.perform(post("/api/v1/supply-chain/firmware-sbom/devices/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.firmwareSbom.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/supply-chain/firmware-sbom/suppliers/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.upserted").value(greaterThanOrEqualTo(3)));

        MvcResult devices = mvc.perform(get("/api/v1/supply-chain/firmware-sbom/devices")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.count").value(greaterThanOrEqualTo(3)))
                .andReturn();

        String deviceId = extractFirstId(devices.getResponse().getContentAsString(), "router-fw");
        String supplierId = extractSupplierId();

        mvc.perform(post("/api/v1/supply-chain/firmware-sbom/devices/" + deviceId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.bound").value(true))
                .andExpect(jsonPath("$.firmwareSbom.applicationId").value(notNullValue()));

        mvc.perform(post("/api/v1/supply-chain/firmware-sbom/merge")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"firmwareSbomId\":\"" + deviceId + "\",\"supplierSbomId\":\""
                                + supplierId + "\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.mergeId").value(notNullValue()))
                .andExpect(jsonPath("$.firmwareSbom.overlapCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/supply-chain/firmware-sbom/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false,\"bindApps\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.merged").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.firmwareSbom.bound").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/supply-chain/firmware-sbom/merges")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/supply-chain/firmware-sbom/cache/lookup")
                        .header("X-API-Key", "test-key")
                        .param("deviceModel", "ACME"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.found").value(true));

        mvc.perform(get("/api/v1/supply-chain/firmware-sbom/evidence")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.wave").value(130))
                .andExpect(jsonPath("$.firmwareSbom.deviceCount").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.firmwareSbom.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/supply-chain/firmware-sbom/devices/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.firmwareSbom.devices").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.firmwareSbom.suppliers").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.firmwareSbom.merges").value(greaterThanOrEqualTo(1)));
    }

    private String extractFirstId(String json, String remoteHint) throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/supply-chain/firmware-sbom/devices?q=" + remoteHint)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String body = listed.getResponse().getContentAsString();
        int idx = body.indexOf("\"id\":\"");
        if (idx < 0) throw new IllegalStateException("device id not found");
        int start = idx + 6;
        int end = body.indexOf('"', start);
        return body.substring(start, end);
    }

    private String extractSupplierId() throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/supply-chain/firmware-sbom/suppliers?q=openssl")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String body = listed.getResponse().getContentAsString();
        int idx = body.indexOf("\"id\":\"");
        if (idx < 0) throw new IllegalStateException("supplier id not found");
        int start = idx + 6;
        int end = body.indexOf('"', start);
        return body.substring(start, end);
    }
}
