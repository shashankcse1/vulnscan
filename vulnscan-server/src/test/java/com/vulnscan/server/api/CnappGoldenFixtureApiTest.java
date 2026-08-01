package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Wave 14 — golden fixture smoke for CNAPP Waves 7–13 against a deterministic inventory graph.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cnappgolden;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class CnappGoldenFixtureApiTest {

    @Autowired MockMvc mvc;

    private static final String FIXTURE = """
            {
              "assets": [
                {"provider":"aws","type":"ec2","externalId":"i-pub-web","name":"web-public",
                 "region":"us-east-1","accountId":"111122223333","public":true,"criticality":4},
                {"provider":"aws","type":"iam-role","externalId":"arn:aws:iam::111122223333:role/AdminRole",
                 "name":"AdminRole","region":"global","accountId":"111122223333","public":false,
                 "tags":{"role":"finance","team":"platform-admin"},
                 "metadata":{"AdministratorAccess":true,"unused":true,"lastUsed":null,
                             "finance":true,"platform-admin":true}},
                {"provider":"aws","type":"s3","externalId":"s3://pii-demo","name":"pii-demo",
                 "region":"us-east-1","accountId":"111122223333","public":true,
                 "tags":{"classification":["PII"]}}
              ],
              "edges": [
                {"from":"i-pub-web","to":"arn:aws:iam::111122223333:role/AdminRole","relation":"assumes"},
                {"from":"arn:aws:iam::111122223333:role/AdminRole","to":"s3://pii-demo","relation":"can-access"},
                {"from":"i-pub-web","to":"i-pub-web","relation":"opens:tcp/22"},
                {"from":"i-pub-web","to":"i-pub-web","relation":"opens:tcp/443"}
              ]
            }
            """;

    private void ingest() throws Exception {
        mvc.perform(post("/api/v1/inventory/ingest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(FIXTURE))
                .andExpect(status().isOk());
    }

    @Test
    void goldenFixtureWavesSevenThroughThirteen() throws Exception {
        ingest();

        mvc.perform(get("/api/v1/cnapp/detect/owner-coverage").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/cnapp/digest/daily").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").exists())
                .andExpect(jsonPath("$.postureScore").exists());

        mvc.perform(get("/api/v1/cnapp/identity/sod-conflicts").header("X-API-Key", "test-key")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/asm/ranked").header("X-API-Key", "test-key").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.surfaces[0].serviceLabels").isArray())
                .andExpect(jsonPath("$.withOpenPorts").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/asm/port-taxonomy").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.adminRemoteListeners").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/cnapp/board/digest").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.digest").exists())
                .andExpect(jsonPath("$.sla").exists());

        mvc.perform(get("/api/v1/cnapp/sla/burndown").header("X-API-Key", "test-key").param("days", "7"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.series").isArray())
                .andExpect(jsonPath("$.windowDays").value(7));

        mvc.perform(get("/api/v1/cnapp/detect/timeline").header("X-API-Key", "test-key")
                        .param("limit", "99999"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(lessThanOrEqualTo(100)));
    }
}
