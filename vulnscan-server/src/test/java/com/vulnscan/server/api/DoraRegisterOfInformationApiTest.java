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
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:dora134;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class DoraRegisterOfInformationApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindEvaluateGenerateExportReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/dora/roi/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.upserted").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.doraRoi.mode").value("roi-forceSeed"));

        mvc.perform(get("/api/v1/compliance/dora/roi")
                        .header("X-API-Key", "test-key")
                        .param("q", "aws"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.count").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/dora/roi")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String entryId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("doraRoi").path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/dora/roi/" + entryId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.bound").value(true))
                .andExpect(jsonPath("$.doraRoi.applicationId").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/dora/roi/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.evaluated").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.doraRoi.gapCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.doraRoi.flagged").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/dora/packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.generated").value(greaterThanOrEqualTo(1)));

        MvcResult packs = mvc.perform(get("/api/v1/compliance/dora/packs")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.count").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String packId = mapper.readTree(packs.getResponse().getContentAsString())
                .path("doraRoi").path("items").path(0).path("id").asText();

        mvc.perform(get("/api/v1/compliance/dora/packs/" + packId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.status").value(is("READY")))
                .andExpect(jsonPath("$.doraRoi.export").value(notNullValue()))
                .andExpect(jsonPath("$.doraRoi.export.rowCount").value(greaterThanOrEqualTo(4)));

        mvc.perform(get("/api/v1/compliance/dora/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.doraRoi.entriesTotal").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.doraRoi.gapCount").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/dora/roi/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.entries").value(greaterThanOrEqualTo(4)))
                .andExpect(jsonPath("$.doraRoi.byFunctionType").value(notNullValue()))
                .andExpect(jsonPath("$.doraRoi.byRiskRating").value(notNullValue()))
                .andExpect(jsonPath("$.doraRoi.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/dora/roi/concentration")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.doraRoi.providerCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.doraRoi.providers[0].concentrationScore").value(notNullValue()))
                .andExpect(jsonPath("$.doraRoi.wave").value(281))
                .andExpect(jsonPath("$.doraRoi.cue").value(notNullValue()));
    }
}
