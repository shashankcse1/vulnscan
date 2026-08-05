package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cra139;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CraTransparencyApiTest {

    @Autowired MockMvc mvc;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void syncAdminAndPublicTransparencyFlow() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/transparency/sync")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"forceSeed\":true,\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.productsUpserted").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.transparency.config.orgName").value("VulnScan GmbH"))
                .andExpect(jsonPath("$.transparency.wave").value(139))
                .andExpect(jsonPath("$.transparency.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/cra/transparency/config")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.config.publicEnabled").value(true))
                .andExpect(jsonPath("$.transparency.config.disclosureEmail").value("security@vulnscan.local"));

        mvc.perform(get("/api/v1/public/cra/products"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.transparency.items[0].remoteId").value(notNullValue()))
                .andExpect(jsonPath("$.transparency.items[0].name").value(notNullValue()))
                .andExpect(jsonPath("$.transparency.items[0].status").value("ACTIVE"));

        MvcResult listed = mvc.perform(get("/api/v1/public/cra/products"))
                .andExpect(status().isOk())
                .andReturn();
        String remoteId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("transparency").path("items").path(0).path("remoteId").asText();

        mvc.perform(get("/api/v1/public/cra/products/" + remoteId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.remoteId").value(remoteId))
                .andExpect(jsonPath("$.transparency.supportPeriodEnd").value(notNullValue()));

        mvc.perform(get("/api/v1/public/cra/support-periods"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.count").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.transparency.items").isArray())
                .andExpect(jsonPath("$.transparency.orgName").value("VulnScan GmbH"));

        mvc.perform(get("/api/v1/public/cra/disclosure-policy"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.acknowledgeHours").value(24))
                .andExpect(jsonPath("$.transparency.criticalFixHours").value(72))
                .andExpect(jsonPath("$.transparency.reporterChannels").isArray())
                .andExpect(jsonPath("$.transparency.wave").value(139));

        mvc.perform(get("/api/v1/public/cra/security.txt"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_PLAIN))
                .andExpect(content().string(containsString("Contact:")))
                .andExpect(content().string(containsString("Policy:")))
                .andExpect(content().string(containsString("Acknowledgments:")))
                .andExpect(content().string(containsString("Calendar: /api/v1/public/cra/support-periods.ics")));

        mvc.perform(get("/api/v1/public/cra/support-periods.ics"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("text/calendar"))
                .andExpect(content().string(containsString("BEGIN:VCALENDAR")))
                .andExpect(content().string(containsString("BEGIN:VEVENT")));

        mvc.perform(get("/api/v1/public/cra/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.activeProducts").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.transparency.soonExpiringSupport").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.transparency.soonExpiringDays").value(90))
                .andExpect(jsonPath("$.transparency.publicEnabled").value(true));

        mvc.perform(put("/api/v1/compliance/cra/transparency/config")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"orgName\":\"Acme Security EU\",\"publicEnabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transparency.updated").value(true))
                .andExpect(jsonPath("$.transparency.config.orgName").value("Acme Security EU"));
    }
}
