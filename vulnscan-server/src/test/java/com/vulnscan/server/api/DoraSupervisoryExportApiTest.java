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
        "spring.datasource.url=jdbc:h2:mem:dorasup152;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class DoraSupervisoryExportApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncGenerateExportDeliverReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/dora/supervisory-packs/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doraSupervisory.entriesEnsured").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doraSupervisory.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/dora/supervisory-packs/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.packs").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doraSupervisory.wave").value(152))
                .andExpect(jsonPath("$.doraSupervisory.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/dora/supervisory-packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"packType\":\"FULL\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.generated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.doraSupervisory.packType").value("FULL"));

        String packId = extractPackId();

        mvc.perform(get("/api/v1/compliance/dora/supervisory-packs/" + packId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.status").value("EXPORTED"))
                .andExpect(jsonPath("$.doraSupervisory.payload.wave").value(152))
                .andExpect(jsonPath("$.doraSupervisory.payload.notLiveFiling").value(true))
                .andExpect(jsonPath("$.doraSupervisory.payload.register.rowCount").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/compliance/dora/supervisory-packs/" + packId + "/deliver")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.dryRun").value(true))
                .andExpect(jsonPath("$.doraSupervisory.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/dora/supervisory-packs/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.doraSupervisory.roiEntries").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.doraSupervisory.wave").value(152))
                .andExpect(jsonPath("$.doraSupervisory.cue").value(notNullValue()));

        // Wave 289 — TLPT pack type
        mvc.perform(post("/api/v1/compliance/dora/supervisory-packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"packType\":\"TLPT\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.packType").value("TLPT"))
                .andExpect(jsonPath("$.doraSupervisory.dryRun").value(true));

        // Wave 289 — ICT_INCIDENT pack type
        mvc.perform(post("/api/v1/compliance/dora/supervisory-packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"packType\":\"ICT_INCIDENT\",\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraSupervisory.packType").value("ICT_INCIDENT"))
                .andExpect(jsonPath("$.doraSupervisory.dryRun").value(true));
    }

    private String extractPackId() throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/compliance/dora/supervisory-packs?status=READY&limit=1")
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
