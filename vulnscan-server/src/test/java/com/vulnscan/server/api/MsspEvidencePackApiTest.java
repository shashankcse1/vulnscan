package com.vulnscan.server.api;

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
        "spring.datasource.url=jdbc:h2:mem:mssp132;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class MsspEvidencePackApiTest {

    @Autowired MockMvc mvc;

    @Test
    void syncBindGenerateExportPullMappedSummaryAndReadiness() throws Exception {
        mvc.perform(post("/api/v1/mssp/customers/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.upserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mssp.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/customers")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.count").value(greaterThanOrEqualTo(3)));

        String customerId = extractCustomerId("acme-bank");

        mvc.perform(post("/api/v1/mssp/customers/" + customerId + "/bind")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"autoCreate\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.bound").value(true))
                .andExpect(jsonPath("$.mssp.applicationId").value(notNullValue()));

        mvc.perform(post("/api/v1/mssp/packs/generate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"customerId\":\"" + customerId + "\",\"packType\":\"FULL\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.generated").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.mssp.packType").value("FULL"));

        String packId = extractPackId(customerId);

        mvc.perform(get("/api/v1/mssp/packs/" + packId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.status").value("READY"))
                .andExpect(jsonPath("$.mssp.export.wave").value(132))
                .andExpect(jsonPath("$.mssp.export.customer.remoteId").value("acme-bank"));

        mvc.perform(post("/api/v1/mssp/packs/" + packId + "/deliver")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.dryRun").value(true))
                .andExpect(jsonPath("$.mssp.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/mssp/pull-mapped")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.packsGenerated").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mssp.readiness.scorePercent").value(notNullValue()));

        mvc.perform(get("/api/v1/mssp/customers/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.customers").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mssp.packsReady").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.mssp.wave").value(132));

        mvc.perform(get("/api/v1/mssp/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mssp.customersActive").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.mssp.wave").value(132))
                .andExpect(jsonPath("$.mssp.cue").value(notNullValue()));
    }

    private String extractCustomerId(String remoteHint) throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/mssp/customers?q=" + remoteHint)
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andReturn();
        String body = listed.getResponse().getContentAsString();
        int idx = body.indexOf("\"id\":\"");
        if (idx < 0) throw new IllegalStateException("customer id not found");
        int start = idx + 6;
        int end = body.indexOf('"', start);
        return body.substring(start, end);
    }

    private String extractPackId(String customerId) throws Exception {
        MvcResult listed = mvc.perform(get("/api/v1/mssp/packs?customerId=" + customerId)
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
