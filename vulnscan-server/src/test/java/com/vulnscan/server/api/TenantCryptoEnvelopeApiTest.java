package com.vulnscan.server.api;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave 197 — per-tenant AES-256-GCM envelope contract: round-trip under the owning tenant,
 * hard failure under any other tenant (different data key + tenant id bound as AEAD).
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:crypto197;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy=",
        // Base64 of 32 bytes — test KEK standing in for VULNSCAN_TENANT_KEK
        "vulnscan.tenant.kek=dnVsbnNjYW4tdGVzdC10ZW5hbnQta2VrLTMyYnl0ZXM="
})
class TenantCryptoEnvelopeApiTest {

    private static final String KEY = "test-key";
    private static final String SECRET = "counsel pack section: CRA Art.13 evidence for the auditor";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    @Test
    void envelopeRoundTripsForOwnerAndFailsForAnotherTenant() throws Exception {
        String tenantA = createTenant("crypto-a", "Crypto A");
        String tenantB = createTenant("crypto-b", "Crypto B");

        mvc.perform(get("/api/v1/tenant/crypto/status")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantCrypto.alg").value("AES-256-GCM"))
                .andExpect(jsonPath("$.tenantCrypto.kekConfigured").value(true));

        Map<String, Object> envelopeA = encrypt(tenantA, SECRET);
        assertThat(envelopeA.get("alg")).isEqualTo("AES-256-GCM");
        assertThat(String.valueOf(envelopeA.get("keyId"))).startsWith("tdk-");
        assertThat(String.valueOf(envelopeA.get("ciphertextB64"))).isNotBlank();
        assertThat(Base64.getDecoder().decode(String.valueOf(envelopeA.get("ivB64"))))
                .as("AES-GCM nonce must be 12 bytes")
                .hasSize(12);
        assertThat(new String(Base64.getDecoder().decode(String.valueOf(envelopeA.get("ciphertextB64")))))
                .as("ciphertext must not contain the plaintext")
                .doesNotContain("counsel pack section");

        // Owner decrypts back to the exact plaintext.
        mvc.perform(post("/api/v1/tenant/crypto/decrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(envelopeA)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantCrypto.decrypted").value(true))
                .andExpect(jsonPath("$.tenantCrypto.plaintext").value(SECRET));

        // Tenant B owns a different data key: the envelope's keyId does not belong to it.
        mvc.perform(post("/api/v1/tenant/crypto/decrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(envelopeA)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value(org.hamcrest.Matchers.containsString("does not belong to tenant")));

        // Strip the keyId hint so the denial has to come from AES-GCM itself.
        Map<String, Object> stripped = new LinkedHashMap<>(envelopeA);
        stripped.remove("keyId");
        // Tenant B must already hold a key, otherwise the failure would be "no data key".
        mvc.perform(post("/api/v1/tenant/crypto/keys/ensure")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tenantCrypto.keyPresent").value(true));

        mvc.perform(post("/api/v1/tenant/crypto/decrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(stripped)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value(org.hamcrest.Matchers.containsString(
                                "Envelope decrypt failed for tenant")));

        // Tampering with the ciphertext fails for the owner too (authenticated encryption).
        Map<String, Object> tampered = new LinkedHashMap<>(envelopeA);
        byte[] ct = Base64.getDecoder().decode(String.valueOf(envelopeA.get("ciphertextB64")));
        ct[0] ^= 0x01;
        tampered.put("ciphertextB64", Base64.getEncoder().encodeToString(ct));
        mvc.perform(post("/api/v1/tenant/crypto/decrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(tampered)))
                .andExpect(status().isForbidden());
    }

    @Test
    void exportsCanBeSealedInATenantEnvelope() throws Exception {
        String tenantA = createTenant("crypto-exp-a", "Crypto Export A");
        String tenantB = createTenant("crypto-exp-b", "Crypto Export B");

        String json = mvc.perform(get("/api/v1/compliance/eu/counsel-pack/export")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .param("envelope", "true"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.status").value("SEALED"))
                .andExpect(jsonPath("$.euCounselPack.exportFormat").value("EU_COUNSEL_PACK_EXPORT"))
                .andReturn().getResponse().getContentAsString();

        Map<String, Object> sealed = map(map(read(json).get("euCounselPack")).get("envelope"));
        assertThat(sealed.get("ciphertextB64")).isNotNull();

        String plaintext = mvc.perform(post("/api/v1/tenant/crypto/decrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(sealed)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(String.valueOf(map(read(plaintext).get("tenantCrypto")).get("plaintext")))
                .as("sealed counsel pack must decrypt back to the real export")
                .contains("EU_COUNSEL_PACK_EXPORT");

        mvc.perform(post("/api/v1/tenant/crypto/decrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(sealed)))
                .andExpect(status().isForbidden());
    }

    // --- helpers ---

    private Map<String, Object> encrypt(String tenantId, String plaintext) throws Exception {
        String json = mvc.perform(post("/api/v1/tenant/crypto/encrypt")
                        .header("X-API-Key", KEY)
                        .header("X-Tenant-Id", tenantId)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("plaintext", plaintext))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return map(read(json).get("tenantCrypto"));
    }

    private Map<String, Object> read(String json) throws Exception {
        return mapper.readValue(json, new TypeReference<>() { });
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : Map.of();
    }

    private String createTenant(String slug, String name) throws Exception {
        String json = mvc.perform(post("/api/v1/tenants")
                        .header("X-API-Key", KEY)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"" + slug + "\",\"name\":\"" + name + "\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return String.valueOf(read(json).get("id"));
    }
}
