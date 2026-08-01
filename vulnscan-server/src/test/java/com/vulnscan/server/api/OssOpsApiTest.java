package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ossops;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class OssOpsApiTest {

    @Autowired MockMvc mvc;

    @Test
    void prometheusAndBomUploadAndProjects() throws Exception {
        mvc.perform(get("/actuator/prometheus").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("vulnscan_scans")))
                .andExpect(content().string(containsString("vulnscan_findings")))
                .andExpect(content().string(containsString("vulnscan_sboms")));

        String bomJson = """
                {"bomFormat":"CycloneDX","specVersion":"1.5","components":[
                  {"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}
                ]}
                """;
        String b64 = Base64.getEncoder().encodeToString(bomJson.getBytes(StandardCharsets.UTF_8));

        mvc.perform(put("/api/v1/bom")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"projectName\":\"payments-api\",\"projectVersion\":\"1.2.3\","
                                + "\"autoCreate\":true,\"reeval\":false,\"bom\":\"" + b64 + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sbomId").exists())
                .andExpect(jsonPath("$.token").exists())
                .andExpect(jsonPath("$.projectName").value("payments-api"))
                .andExpect(jsonPath("$.projectVersion").value("1.2.3"))
                .andExpect(jsonPath("$.format").value("CycloneDX"))
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/project").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.projects[0].name").exists());
    }
}
