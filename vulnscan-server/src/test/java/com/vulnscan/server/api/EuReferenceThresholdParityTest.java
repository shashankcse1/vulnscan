package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 257 — samples/reference/{role}/expected-thresholds.json must match gate thresholdsFor(). */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu257_parity;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuReferenceThresholdParityTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Autowired MockMvc mvc;

    @Test
    void referenceThresholdJsonMatchesGate() throws Exception {
        assertRoleParity("manufacturer");
        assertRoleParity("mssp");
        assertRoleParity("dora-fi");
    }

    private void assertRoleParity(String role) throws Exception {
        Path jsonPath = Path.of("..", "samples", "reference", role, "expected-thresholds.json")
                .toAbsolutePath().normalize();
        if (!Files.isRegularFile(jsonPath)) {
            // Fallback when surefire user.dir is the repo root
            jsonPath = Path.of("samples", "reference", role, "expected-thresholds.json")
                    .toAbsolutePath().normalize();
        }
        if (!Files.isRegularFile(jsonPath)) {
            jsonPath = Path.of(System.getProperty("user.dir"), "..", "samples", "reference", role, "expected-thresholds.json")
                    .normalize();
        }
        assertThat(Files.isRegularFile(jsonPath))
                .as("expected-thresholds.json for " + role + " at " + jsonPath)
                .isTrue();
        JsonNode expected = MAPPER.readTree(Files.readString(jsonPath));

        MvcResult result = mvc.perform(get("/api/v1/compliance/eu/proof/gate")
                        .param("role", role)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode live = MAPPER.readTree(result.getResponse().getContentAsString())
                .path("euProof").path("thresholds");
        assertThat(live.isObject()).isTrue();

        Iterator<Map.Entry<String, JsonNode>> fields = expected.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> e = fields.next();
            JsonNode actual = live.get(e.getKey());
            assertThat(actual)
                    .as(role + " missing threshold key " + e.getKey())
                    .isNotNull();
            assertThat(normalize(actual))
                    .as(role + "." + e.getKey())
                    .isEqualTo(normalize(e.getValue()));
        }
    }

    private static Object normalize(JsonNode n) {
        if (n == null || n.isNull()) return null;
        if (n.isBoolean()) return n.booleanValue();
        if (n.isIntegralNumber()) return n.longValue();
        if (n.isFloatingPointNumber()) return n.doubleValue();
        if (n.isTextual()) return n.asText();
        return n.toString();
    }
}
