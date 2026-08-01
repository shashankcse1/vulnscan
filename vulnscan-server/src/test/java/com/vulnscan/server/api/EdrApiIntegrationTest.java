package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Offline E2E: ingest → deep sync (vendor skipped) → list → gated contain/RTR dry-run.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:edreit;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class EdrApiIntegrationTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void edrIngestDeepSyncCoverageAndGatedActions() throws Exception {
        String ingest = new ClassPathResource("edr/crowdstrike-ingest.json")
                .getContentAsString(StandardCharsets.UTF_8);

        mvc.perform(post("/api/v1/edr/ingest")
                        .header("X-API-Key", "test-key")
                        .param("format", "crowdstrike")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(ingest))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertsCreated").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.agentsUpserted").value(greaterThanOrEqualTo(2)));

        mvc.perform(post("/api/v1/edr/sync/deep")
                        .header("X-API-Key", "test-key")
                        .param("provider", "auto")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.crowdstrike.mode").value("skipped"))
                .andExpect(jsonPath("$.defender.mode").value("skipped"))
                .andExpect(jsonPath("$.incidentsGrouped").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.iocsExtracted").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.overview.incidentsOpen").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.overview.iocs").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.overview.actionsEnabled").value(true))
                .andExpect(jsonPath("$.overview.rtrTemplates").isArray())
                .andExpect(jsonPath("$.overview.crowdStrikeApi.configured").value(false));

        mvc.perform(get("/api/v1/edr/overview").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.agents").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.openAlerts").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.incidentsOpen").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.iocs").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.actionsEnabled").exists())
                .andExpect(jsonPath("$.crowdStrikeApi").exists())
                .andExpect(jsonPath("$.falconApi").exists()); // compat key

        mvc.perform(get("/api/v1/edr/agents").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(2))));

        mvc.perform(get("/api/v1/edr/alerts").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(2))));

        mvc.perform(get("/api/v1/edr/incidents").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/edr/iocs").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));

        mvc.perform(get("/api/v1/edr/coverage").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.agents").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.online").exists())
                .andExpect(jsonPath("$.offline").exists())
                .andExpect(jsonPath("$.byPlatform").exists());

        mvc.perform(get("/api/v1/edr/assets").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/edr/assets").header("X-API-Key", "test-key").param("kind", "host-group"))
                .andExpect(status().isOk());

        // legacy path aliases
        mvc.perform(get("/api/v1/edr/falcon/coverage").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.agents").exists());
        mvc.perform(get("/api/v1/edr/falcon/assets").header("X-API-Key", "test-key"))
                .andExpect(status().isOk());

        MvcResult agentsRes = mvc.perform(get("/api/v1/edr/agents").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode agents = mapper.readTree(agentsRes.getResponse().getContentAsString());
        assertTrue(agents.isArray() && agents.size() >= 1);
        String agentId = agents.get(0).path("id").asText();
        assertFalse(agentId.isBlank());
        boolean containedBefore = agents.get(0).path("contained").asBoolean(false);

        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/contain")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmAction\":true,\"reason\":\"e2e-contain\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("dry-run"))
                .andExpect(jsonPath("$.accepted").value(true));

        // dry-run must not flip contained
        MvcResult afterDry = mvc.perform(get("/api/v1/edr/agents").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode afterAgents = mapper.readTree(afterDry.getResponse().getContentAsString());
        JsonNode same = null;
        for (JsonNode a : afterAgents) {
            if (agentId.equals(a.path("id").asText())) {
                same = a;
                break;
            }
        }
        assertTrue(same != null);
        assertEquals(containedBefore, same.path("contained").asBoolean(false));

        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/contain")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"no-confirm\"}"))
                .andExpect(status().isBadRequest());

        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/rtr")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"command":"ps","confirmAction":true,"reason":"e2e-rtr","dryRun":true}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mode").value("dry-run"))
                .andExpect(jsonPath("$.accepted").value(true))
                .andExpect(jsonPath("$.command").value("ps"));

        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/rtr")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"command":"rm -rf /","confirmAction":true,"reason":"e2e-bad"}
                                """))
                .andExpect(status().isBadRequest());

        // live local contain (no vendor) then lift
        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/contain")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmAction\":true,\"reason\":\"e2e-live-contain\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.contained").value(true));

        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/lift")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmAction\":true,\"reason\":\"e2e-live-lift\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.contained").value(false));

        // short reason rejected
        mvc.perform(post("/api/v1/edr/agents/" + agentId + "/contain")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"confirmAction\":true,\"reason\":\"x\",\"dryRun\":true}"))
                .andExpect(status().isBadRequest());

        // full sync nests deep
        mvc.perform(post("/api/v1/edr/sync")
                        .header("X-API-Key", "test-key")
                        .param("provider", "crowdstrike")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.crowdstrike.mode").value("skipped"))
                .andExpect(jsonPath("$.deep.crowdstrike.mode").value("skipped"))
                .andExpect(jsonPath("$.deep.overview.actionsEnabled").value(true));
    }
}
