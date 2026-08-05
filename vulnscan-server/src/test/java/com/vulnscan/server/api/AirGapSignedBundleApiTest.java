package com.vulnscan.server.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 186 — Ed25519-signed air-gap bundle export/import round trip and tamper rejection. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:airgap186;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapSignedBundleApiTest {

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    @Test
    @SuppressWarnings("unchecked")
    void exportSignedImportsBackAndRejectsTamperedManifest() throws Exception {
        mvc.perform(post("/api/v1/integrations/airgap/bundle/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"domains\":[\"kubescape\"]}"))
                .andExpect(status().isOk());

        String exportJson = mvc.perform(post("/api/v1/integrations/airgap/bundle/export-signed")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.algorithm").value("ED25519"))
                .andExpect(jsonPath("$.wave").value(186))
                .andReturn().getResponse().getContentAsString();

        Map<String, Object> export = mapper.readValue(exportJson, new TypeReference<>() { });
        String manifestHash = String.valueOf(export.get("manifestHash"));
        String signature = String.valueOf(export.get("signature"));
        String publicKeyPem = String.valueOf(export.get("publicKeyPem"));
        Map<String, Object> manifest = (Map<String, Object>) export.get("manifest");

        assertThat(manifestHash).hasSize(64);
        assertThat(publicKeyPem).startsWith("-----BEGIN PUBLIC KEY-----");
        assertThat(String.valueOf(export.get("keyId"))).hasSize(32);

        Map<String, Object> good = new LinkedHashMap<>();
        good.put("manifest", manifest);
        good.put("signature", signature);
        good.put("publicKeyPem", publicKeyPem);
        good.put("keyId", export.get("keyId"));

        mvc.perform(post("/api/v1/integrations/airgap/bundle/import-signed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content(mapper.writeValueAsString(good)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.manifestHash").value(manifestHash))
                .andExpect(jsonPath("$.imported.marked").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        Map<String, Object> tamperedManifest = mapper.readValue(
                mapper.writeValueAsString(manifest), new TypeReference<Map<String, Object>>() { });
        List<Map<String, Object>> domains = (List<Map<String, Object>>) tamperedManifest.get("domains");
        assertThat(domains).isNotEmpty();
        domains.get(0).put("itemCount", 999999);
        domains.get(0).put("status", "READY");

        Map<String, Object> tampered = new LinkedHashMap<>(good);
        tampered.put("manifest", tamperedManifest);

        mvc.perform(post("/api/v1/integrations/airgap/bundle/import-signed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content(mapper.writeValueAsString(tampered)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("signature verification failed"));
    }
}
