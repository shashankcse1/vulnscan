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
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Waves 209–213 — article hashes, air-gap trust roots, isolation drill, reference acceptance. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu209_213;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuLeadershipHardenApiTest {

    @Autowired MockMvc mvc;

    @Test
    void hardenLeadershipSurfaces() throws Exception {
        // Wave 209 — article sync pins content hashes
        mvc.perform(post("/api/v1/compliance/eu/articles/sync")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk());

        mvc.perform(get("/api/v1/compliance/eu/articles/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euArticles.bindingsHashed").value(greaterThanOrEqualTo(1)));

        // Wave 210 — pin session trust root + transfer receipt
        mvc.perform(post("/api/v1/integrations/airgap/trust-roots/pin-session")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.registered").value(true))
                .andExpect(jsonPath("$.keyId").value(notNullValue()));

        mvc.perform(get("/api/v1/integrations/airgap/trust-roots/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/integrations/airgap/transfer-receipts")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceExport\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.recorded").value(true))
                .andExpect(jsonPath("$.manifestHash").value(notNullValue()));

        // Wave 212 — isolation drill
        mvc.perform(post("/api/v1/mssp/portal/isolation-drill")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspPortal.wave").value(212))
                .andExpect(jsonPath("$.msspPortal.pass").value(true))
                .andExpect(jsonPath("$.msspPortal.checksPassed").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/mssp/portal/isolation-drill/latest")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.msspPortal.available").value(true))
                .andExpect(jsonPath("$.msspPortal.pass").value(true))
                .andExpect(jsonPath("$.msspPortal.ageHours").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.msspPortal.drillOpen").value(notNullValue()));

        // Wave 213 — reference acceptance (may fail gate on fresh lab; still returns contract)
        mvc.perform(post("/api/v1/compliance/eu/proof/reference-acceptance")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"role\":\"manufacturer\",\"runIsolationDrill\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.wave").value(213))
                .andExpect(jsonPath("$.euProof.role").value("manufacturer"))
                .andExpect(jsonPath("$.euProof.bindingsHashed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euProof.msspIsolationPass").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.pass").value(notNullValue()));

        // Wave 216/239 — gate includes minBindingsHashed + acceptance freshness
        mvc.perform(get("/api/v1/compliance/eu/proof/gate")
                        .param("role", "manufacturer")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.thresholds.minBindingsHashed").value(1))
                .andExpect(jsonPath("$.euProof.thresholds.requireAcceptanceFresh").value(true))
                .andExpect(jsonPath("$.euProof.live.bindingsHashed").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euProof.live.acceptancePass").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.wave").value(239));

        // Waves 220/236 — evaluator share pack + QES/air-gap enrich
        mvc.perform(post("/api/v1/compliance/eu/proof/evaluator-share")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"role\":\"manufacturer\",\"runIsolationDrill\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.role").value("manufacturer"))
                .andExpect(jsonPath("$.euProof.acceptance").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.export").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.counselExcerpt").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.qesReturn").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.airGapReceipt").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.wave").value(248))
                .andExpect(jsonPath("$.euProof.pass").value(notNullValue()));

        // Wave 248 — share history surfaces detail_json + age/stale cues
        mvc.perform(get("/api/v1/compliance/eu/proof/evaluator-shares")
                        .param("limit", "5")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.count").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.euProof.items[0].roleCue").value("manufacturer"))
                .andExpect(jsonPath("$.euProof.items[0].airGapReceiptAvailable").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.items[0].ageHours").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.euProof.items[0].shareOpen").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.wave").value(248));

        // Wave 266/267 — week-ops close persists skipAcceptance on share history
        mvc.perform(post("/api/v1/compliance/eu/path/week-ops-close")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"role\":\"manufacturer\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.wave").value(266))
                .andExpect(jsonPath("$.euPath.shareWave").value(248))
                .andExpect(jsonPath("$.euPath.skipAcceptance").value(true));
        mvc.perform(get("/api/v1/compliance/eu/proof/evaluator-shares")
                        .param("limit", "5")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.items[0].skipAcceptance").value(true));

        // Wave 276 — durable lastCloseShare on proof board
        mvc.perform(get("/api/v1/compliance/eu/proof")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.lastCloseShare.available").value(true))
                .andExpect(jsonPath("$.euProof.lastCloseShare.skipAcceptance").value(true))
                .andExpect(jsonPath("$.euProof.lastCloseShare.ageHours").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.euProof.lastCloseShare.shareOpen").value(notNullValue()));

        // Wave 246 — proof board acceptance freshness + QES/receipt excerpts
        mvc.perform(get("/api/v1/compliance/eu/proof")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.acceptanceOpen").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.acceptanceAgeHours").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.qesReturn").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.airGapReceipt").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.airGapReceipt.available").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.counselPackHref").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.offlineVerifyCue").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.wave").value(246));

        // Wave 252 — acceptance refresh recovers when prior run is open/fail (gate skips stale while refreshing)
        mvc.perform(post("/api/v1/compliance/eu/proof/reference-acceptance")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"role\":\"dora-fi\",\"runIsolationDrill\":false}"))
                .andExpect(status().isOk());
        mvc.perform(post("/api/v1/compliance/eu/proof/reference-acceptance")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"role\":\"manufacturer\",\"runIsolationDrill\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euProof.gatePass").value(notNullValue()))
                .andExpect(jsonPath("$.euProof.wave").value(213));
    }
}
