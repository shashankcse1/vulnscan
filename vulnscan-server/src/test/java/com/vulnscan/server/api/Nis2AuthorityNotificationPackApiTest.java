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
        "spring.datasource.url=jdbc:h2:mem:nis2auth150;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class Nis2AuthorityNotificationPackApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncGenerateExportDeliverReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/nis2/authority-packs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityPack.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.authorityPack.incidentsEnsured").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.authorityPack.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/nis2/authority-packs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityPack.packs").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.authorityPack.wave").value(150))
                .andExpect(jsonPath("$.authorityPack.cue").value(notNullValue()));

        String incidentId = extractIncidentId();

        mvc.perform(post("/api/v1/compliance/nis2/authority-packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"incidentId\":\"" + incidentId + "\",\"packType\":\"FULL\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityPack.generated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.authorityPack.packType").value("FULL"));

        String packId = extractPackId();

        mvc.perform(get("/api/v1/compliance/nis2/authority-packs/" + packId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityPack.status").value("EXPORTED"))
                .andExpect(jsonPath("$.authorityPack.payload.wave").value(150))
                .andExpect(jsonPath("$.authorityPack.payload.notLiveFiling").value(true))
                .andExpect(jsonPath("$.authorityPack.payload.incident.id").value(incidentId));

        mvc.perform(post("/api/v1/compliance/nis2/authority-packs/" + packId + "/deliver")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityPack.dryRun").value(true))
                .andExpect(jsonPath("$.authorityPack.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/nis2/authority-packs/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authorityPack.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.authorityPack.openIncidents").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.authorityPack.wave").value(150))
                .andExpect(jsonPath("$.authorityPack.cue").value(notNullValue()));
    }

    private String extractIncidentId() throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/compliance/nis2/incidents?limit=1")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        return mapper.readTree(listed.getResponse().getContentAsString())
                .path("nis2").path("items").path(0).path("id").asText();
    }

    private String extractPackId() throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/compliance/nis2/authority-packs?status=READY&limit=1")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String body = listed.getResponse().getContentAsString();
        int idx = body.indexOf("\"id\":\"");
        if (idx < 0) throw new IllegalStateException("pack id not found");
        int start = idx + 6;
        int end = body.indexOf('"', start);
        return body.substring(start, end);
    }
}
