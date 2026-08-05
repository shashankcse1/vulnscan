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

import static org.hamcrest.Matchers.anyOf;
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
        "spring.datasource.url=jdbc:h2:mem:cra127;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraNis2EvidenceApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncBindEvaluateGenerateExportReadinessFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/products/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mode").value("products-forceSeed"));

        mvc.perform(post("/api/v1/compliance/cra/obligations/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.upserted").value(greaterThanOrEqualTo(5)));

        mvc.perform(get("/api/v1/compliance/cra/products")
                        .header("X-API-Key", "test-key")
                        .param("q", "vulnscan"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/compliance/cra/products")
                        .header("X-API-Key", "test-key")
                        .param("limit", "5"))
                .andExpect(status().isOk())
                .andReturn();
        String productId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(post("/api/v1/compliance/cra/products/" + productId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(true))
                .andExpect(jsonPath("$.applicationId").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/cra/obligations/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"productId\":\"" + productId + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.evaluated").value(greaterThanOrEqualTo(5)));

        mvc.perform(post("/api/v1/compliance/cra/evidence-packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"productId\":\"" + productId + "\",\"packType\":\"AUDITOR\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.generated").value(greaterThanOrEqualTo(1)));

        MvcResult packs = mvc.perform(get("/api/v1/compliance/cra/evidence-packs")
                        .header("X-API-Key", "test-key")
                        .param("productId", productId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)))
                .andReturn();
        String packId = mapper.readTree(packs.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        mvc.perform(get("/api/v1/compliance/cra/evidence-packs/" + packId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(anyOf(is("READY"), is("DRAFT"))))
                .andExpect(jsonPath("$.export").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scorePercent").value(notNullValue()))
                .andExpect(jsonPath("$.obligationsTotal").value(greaterThanOrEqualTo(5)));

        mvc.perform(get("/api/v1/compliance/cra/products/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.products").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.obligations").value(greaterThanOrEqualTo(5)))
                .andExpect(jsonPath("$.cue").value(notNullValue()));
    }
}
