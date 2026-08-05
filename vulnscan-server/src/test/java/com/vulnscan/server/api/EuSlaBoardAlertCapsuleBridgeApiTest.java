package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu176;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuSlaBoardAlertCapsuleBridgeApiTest {

    @Autowired MockMvc mvc;

    @Test
    void evaluateSealLinkSummaryFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/sla-board/capsules/readiness")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.wave").value(176))
                .andExpect(jsonPath("$.euSlaCapsule.cue").value(notNullValue()));

        mvc.perform(post("/api/v1/compliance/eu/sla-board/alerts/evaluate")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaAlerts.alertsCreated").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/compliance/eu/sla-board/capsules/seal")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.sealed").value(true))
                .andExpect(jsonPath("$.euSlaCapsule.link.alertId").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaCapsule.link.capsuleId").value(notNullValue()))
                .andExpect(jsonPath("$.euSlaCapsule.link.status").value("LINKED"));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/capsules/links")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(get("/api/v1/compliance/eu/sla-board/capsules/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.linked").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euSlaCapsule.wave").value(176));

        mvc.perform(post("/api/v1/compliance/eu/sla-board/capsules/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euSlaCapsule.wave").value(176));
    }
}
