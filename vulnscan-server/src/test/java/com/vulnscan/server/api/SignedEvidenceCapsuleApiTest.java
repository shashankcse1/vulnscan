package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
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
        "spring.datasource.url=jdbc:h2:mem:cap137;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class SignedEvidenceCapsuleApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void ensureKeySealVerifyExportSummaryFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/capsules/keys/ensure")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.keyId").value(notNullValue()))
                .andExpect(jsonPath("$.capsules.alg").value(notNullValue()))
                .andExpect(jsonPath("$.capsules.created").value(true));

        MvcResult sealed = mvc.perform(post("/api/v1/compliance/capsules/seal")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"capsuleType\":\"EU_READINESS\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.sealed").value(true))
                .andExpect(jsonPath("$.capsules.payloadHash").value(notNullValue()))
                .andExpect(jsonPath("$.capsules.signatureBase64").value(notNullValue()))
                .andReturn();
        String capsuleId = mapper.readTree(sealed.getResponse().getContentAsString())
                .path("capsules").path("id").asText();

        mvc.perform(post("/api/v1/compliance/capsules/verify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"capsuleId\":\"" + capsuleId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.valid").value(true));

        MvcResult exported = mvc.perform(get("/api/v1/compliance/capsules/" + capsuleId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.payloadHash").value(notNullValue()))
                .andExpect(jsonPath("$.capsules.signature").value(notNullValue()))
                .andExpect(jsonPath("$.capsules.publicKeyId").value(notNullValue()))
                .andExpect(jsonPath("$.capsules.format").value("EVIDENCE_CAPSULE_SNEAKERNET"))
                .andExpect(jsonPath("$.capsules.publicKeyPem").value(notNullValue()))
                .andReturn();

        // Wave 215 — offline sneakernet verify with inline publicKeyPem (no DB key lookup)
        var exp = mapper.readTree(exported.getResponse().getContentAsString()).path("capsules");
        String offlineBody = mapper.createObjectNode()
                .put("payloadHash", exp.path("payloadHash").asText())
                .put("signature", exp.path("signature").asText())
                .put("publicKeyPem", exp.path("publicKeyPem").asText())
                .toString();
        mvc.perform(post("/api/v1/compliance/capsules/verify")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content(offlineBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.valid").value(true))
                .andExpect(jsonPath("$.capsules.mode").value("offline-pem"))
                .andExpect(jsonPath("$.capsules.wave").value(215));

        mvc.perform(get("/api/v1/compliance/capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.sealed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.capsules.wave").value(137))
                .andExpect(jsonPath("$.capsules.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capsules.keysActive").value(true))
                .andExpect(jsonPath("$.capsules.sealedCount").value(greaterThanOrEqualTo(1)));
    }
}
