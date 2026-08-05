package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.JsonNode;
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

/** Wave 184 — external QES handoff pack lite. Not eIDAS QES / not TSP product. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu184;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuQesHandoffApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void prepareSummaryReadinessExportFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/qes-handoff/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.wave").value(184))
                .andExpect(jsonPath("$.euQesHandoff.cue").value(notNullValue()));

        MvcResult prepareResult = mvc.perform(post("/api/v1/compliance/eu/qes-handoff/prepare")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.prepared").value(true))
                .andExpect(jsonPath("$.euQesHandoff.docAttach").value(notNullValue()))
                .andExpect(jsonPath("$.euQesHandoff.suggestedTspFields").value(notNullValue()))
                .andExpect(jsonPath("$.euQesHandoff.checklist").isArray())
                .andExpect(jsonPath("$.euQesHandoff.wave").value(283))
                .andExpect(jsonPath("$.euQesHandoff.cue").value(notNullValue()))
                .andReturn();

        String packId = mapper.readTree(prepareResult.getResponse().getContentAsString())
                .path("euQesHandoff").path("id").asText();

        mvc.perform(get("/api/v1/compliance/eu/qes-handoff/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.packs").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euQesHandoff.wave").value(184));

        mvc.perform(get("/api/v1/compliance/eu/qes-handoff/" + packId + "/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.export.format").value("EU_QES_HANDOFF_PACK_EXPORT"))
                .andExpect(jsonPath("$.euQesHandoff.export.kit.id").value(packId))
                .andExpect(jsonPath("$.euQesHandoff.wave").value(184));

        // Wave 214 — mark SENT then record return with matching capsule hash cue
        mvc.perform(post("/api/v1/compliance/eu/qes-handoff/" + packId + "/mark-sent")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"receiptStub\":\"TSP-outbound-stub\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.status").value("SENT"))
                .andExpect(jsonPath("$.euQesHandoff.sent").value(true))
                .andExpect(jsonPath("$.euQesHandoff.wave").value(214));

        JsonNode prepareTree = mapper.readTree(prepareResult.getResponse().getContentAsString())
                .path("euQesHandoff");
        String capsuleHash = prepareTree.path("capsuleHash").asText(null);

        mvc.perform(post("/api/v1/compliance/eu/qes-handoff/" + packId + "/return")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content(capsuleHash == null || capsuleHash.isBlank()
                                ? "{\"receiptStub\":\"QTSP-return-stub\"}"
                                : "{\"returnedHash\":\"" + capsuleHash + "\",\"receiptStub\":\"QTSP-return-stub\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euQesHandoff.status").value("RETURNED"))
                .andExpect(jsonPath("$.euQesHandoff.returned").value(true))
                .andExpect(jsonPath("$.euQesHandoff.hashMatch").value(true))
                .andExpect(jsonPath("$.euQesHandoff.wave").value(214));
    }
}
