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

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:apiit;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class ApiIntegrationTest {

    @Autowired
    MockMvc mvc;

    @TempDir
    Path dir;

    @Test
    void unauthorizedWithoutApiKey() throws Exception {
        mvc.perform(get("/api/v1/scans")).andExpect(status().isUnauthorized());
    }

    @Test
    void healthExemptFromApiKey() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
    }

    @Test
    void teamSpaIsServedWithoutApiKey() throws Exception {
        mvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.content()
                        .string(org.hamcrest.Matchers.containsString("VulnScan")));
        mvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl("/index.html"));
        mvc.perform(get("/team"))
                .andExpect(status().isOk())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl("/index.html"));
    }

    @Test
    void scannersListIsReal() throws Exception {
        mvc.perform(get("/api/v1/scanners").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(10))));
    }

    @Test
    void createSecretsScanAndFetchFindings() throws Exception {
        Files.writeString(dir.resolve("App.java"), """
                class App {
                  void x() {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);
        String body = """
                {"targetType":"SECRETS","target":"%s","wait":true}
                """.formatted(dir.toString().replace("\\", "\\\\"));
        MvcResult created = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andReturn();
        String json = created.getResponse().getContentAsString();
        String id = json.replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(get("/api/v1/scans/" + id + "/findings").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/scans/" + id + "/report").header("X-API-Key", "test-key")
                        .param("format", "json"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/scans/" + id + "/coverage").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId").value(id));

        mvc.perform(post("/api/v1/scans/" + id + "/correlate").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("recorrelated"));
    }

    @Test
    void suppressionsSchedulesApplicationsAuditAreReal() throws Exception {
        mvc.perform(post("/api/v1/suppressions")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"fingerprint":"fp-test-1","reason":"accepted risk","reasonCode":"ACCEPTED_RISK","ticket":"JIRA-1","createdBy":"test"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fingerprint").value("fp-test-1"))
                .andExpect(jsonPath("$.reasonCode").value("ACCEPTED_RISK"));

        mvc.perform(get("/api/v1/suppressions").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(post("/api/v1/schedules")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"cron":"0 0 * * * *","targetType":"SECRETS","target":"/tmp","options":{}}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cron").value("0 0 * * * *"));

        mvc.perform(get("/api/v1/schedules").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/applications")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"payments","owners":"sec","repositoryIds":[]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("payments"));

        mvc.perform(get("/api/v1/applications").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/audit").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/audit/export").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.containsString("ndjson")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("\"action\"")));

        mvc.perform(get("/api/v1/metrics/overview").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalScans").exists())
                .andExpect(jsonPath("$.severityBreakdown").exists())
                .andExpect(jsonPath("$.scansByType").exists())
                .andExpect(jsonPath("$.reposByLanguage").exists());

        mvc.perform(get("/api/v1/findings").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());
    }

    @Test
    void repositoryDiscoverFilesystem() throws Exception {
        Files.createDirectories(dir.resolve(".git"));
        Files.writeString(dir.resolve("pom.xml"), "<project></project>");
        mvc.perform(post("/api/v1/repositories/discover")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"target\":\"" + dir.toString().replace("\\", "\\\\") + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.repositoriesFound").exists());
    }

    @Test
    void inventoryEdrIastAndMobileFirmwareEndpointsAreReal() throws Exception {
        mvc.perform(get("/api/v1/inventory/graph").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.assetCount").exists())
                .andExpect(jsonPath("$.edges").exists());

        mvc.perform(get("/api/v1/edr/overview").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.agents").exists())
                .andExpect(jsonPath("$.openAlerts").exists());

        mvc.perform(post("/api/v1/edr/ingest")
                        .header("X-API-Key", "test-key")
                        .param("format", "crowdstrike")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"resources":[{"hostname":"api-host","status":"offline","device_id":"d9","agent_version":""}],
                                 "alerts":[{"name":"Credential Access","severity":"high","hostname":"api-host","description":"lsass"}]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertsCreated").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/edr/alerts").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(post("/api/v1/edr/sync")
                        .header("X-API-Key", "test-key")
                        .param("provider", "auto")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.crowdstrike.mode").exists())
                .andExpect(jsonPath("$.defender.mode").exists())
                .andExpect(jsonPath("$.deep").exists());

        mvc.perform(get("/api/v1/inventory/coverage").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.coveragePercent").exists());

        mvc.perform(get("/api/v1/compliance/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.frameworks").exists());

        mvc.perform(get("/api/v1/cnapp/issues").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issues").exists());

        mvc.perform(get("/api/v1/cnapp/code-to-cloud").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.links").exists());

        mvc.perform(get("/api/v1/cnapp/sla").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.policy").exists());

        mvc.perform(get("/api/v1/cnapp/playbooks").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/cnapp/k8s-to-cloud").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.links").exists());

        mvc.perform(post("/api/v1/inventory/graph/enrich")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.edgesAdded").exists());

        mvc.perform(get("/api/v1/edr/incidents").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/edr/iocs").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/edr/host-vulns").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/edr/policies").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(post("/api/v1/iast/events")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                [{"agentId":"t","appName":"demo","eventType":"SQL_INJECTION","severity":"CRITICAL",
                                  "title":"sqli","location":"Dao","evidence":"OR 1=1"}]
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ingested").value(1));

        mvc.perform(get("/api/v1/iast/events").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/auth/sso").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.samlMetadataUrl").exists());

        Path apk = dir.resolve("app.apk");
        try (java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(Files.newOutputStream(apk))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("res/values/strings.xml"));
            zos.write("<string name=\"k\">AKIAIOSFODNN7EXAMPLE</string>".getBytes());
            zos.closeEntry();
        }
        String mobileBody = """
                {"targetType":"MOBILE","target":"%s","wait":true}
                """.formatted(apk.toString().replace("\\", "\\\\"));
        mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mobileBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"));

        Path fw = dir.resolve("device.bin");
        Files.writeString(fw, "BusyBox v1.36\0ghp_abcdefghijklmnopqrstuvwxyz0123456789\0");
        String fwBody = """
                {"targetType":"FIRMWARE","target":"%s","wait":true}
                """.formatted(fw.toString().replace("\\", "\\\\"));
        mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(fwBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"));

        Path iast = dir.resolve("events.json");
        Files.writeString(iast, """
                {"events":[{"agentId":"a","appName":"x","eventType":"SQL_INJECTION","severity":"CRITICAL",
                "title":"sqli","location":"Dao","evidence":"bad"}]}
                """);
        String iastBody = """
                {"targetType":"IAST","target":"%s","wait":true}
                """.formatted(iast.toString().replace("\\", "\\\\"));
        MvcResult iastScan = mvc.perform(post("/api/v1/scans")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(iastBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("COMPLETED"))
                .andReturn();
        String iastId = iastScan.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");
        mvc.perform(get("/api/v1/scans/" + iastId + "/attack-paths").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pathCount").exists())
                .andExpect(jsonPath("$.nodes").exists());

        MvcResult tenant = mvc.perform(post("/api/v1/tenants")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"slug\":\"acme\",\"name\":\"Acme\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.slug").value("acme"))
                .andReturn();
        String tenantId = tenant.getResponse().getContentAsString()
                .replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");

        mvc.perform(post("/api/v1/tenants/" + tenantId + "/members")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"subject\":\"alice@acme.io\",\"role\":\"ANALYST\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject").value("alice@acme.io"));

        mvc.perform(get("/api/v1/tenants/" + tenantId + "/members").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));
    }
}
