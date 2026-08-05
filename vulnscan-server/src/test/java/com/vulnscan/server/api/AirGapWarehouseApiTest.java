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

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 189 — signed bundle warehouse: store, diff and rollback against a temp warehouse dir. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:airgap189;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.airgap.warehouse-dir=${java.io.tmpdir}/vulnscan-airgap-warehouse-test",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapWarehouseApiTest {

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    @Test
    void storesTwoBundlesAndRollsBackToThePreviousHash() throws Exception {
        Map<String, Object> first = store();
        String firstHash = String.valueOf(first.get("manifestHash"));
        assertThat(Files.exists(Paths.get(String.valueOf(first.get("path"))))).isTrue();
        assertThat(String.valueOf(first.get("path")))
                .contains("vulnscan-airgap-warehouse-test");

        mvc.perform(post("/api/v1/integrations/airgap/bundle/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"forceSeed\":true,\"domains\":[\"kubescape\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.succeeded").value(greaterThanOrEqualTo(1)));

        Map<String, Object> second = store();
        String secondHash = String.valueOf(second.get("manifestHash"));
        assertThat(secondHash).isNotEqualTo(firstHash);

        mvc.perform(get("/api/v1/integrations/airgap/warehouse/list")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.items[0].manifestHash").value(secondHash))
                .andExpect(jsonPath("$.items[0].active").value(true));

        mvc.perform(get("/api/v1/integrations/airgap/warehouse/diff")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeHash").value(secondHash))
                .andExpect(jsonPath("$.previousHash").value(firstHash))
                .andExpect(jsonPath("$.hashChanged").value(true))
                .andExpect(jsonPath("$.rollbackAvailable").value(true));

        mvc.perform(post("/api/v1/integrations/airgap/warehouse/rollback")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.activeHash").value(secondHash));

        mvc.perform(post("/api/v1/integrations/airgap/warehouse/rollback")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(false))
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.rolledBackTo").value(firstHash))
                .andExpect(jsonPath("$.replacedHash").value(secondHash))
                .andExpect(jsonPath("$.activeHash").value(firstHash));

        mvc.perform(get("/api/v1/integrations/airgap/warehouse/diff")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.activeHash").value(firstHash));
    }

    private Map<String, Object> store() throws Exception {
        String json = mvc.perform(post("/api/v1/integrations/airgap/warehouse/store")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.stored").value(true))
                .andExpect(jsonPath("$.wave").value(189))
                .andReturn().getResponse().getContentAsString();
        return mapper.readValue(json, new TypeReference<>() { });
    }
}
