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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:blindspot128;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class BlindSpotCoverageApiTest {

    @Autowired MockMvc mvc;

    @Test
    void summaryHasScoreAndDrivers() throws Exception {
        mvc.perform(get("/api/v1/cnapp/blind-spot/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.blindSpotScore").value(notNullValue()))
                .andExpect(jsonPath("$.scoreScale").value("0-100 higher=worse"))
                .andExpect(jsonPath("$.grade").value(notNullValue()))
                .andExpect(jsonPath("$.cue").value(notNullValue()));

        mvc.perform(get("/api/v1/cnapp/blind-spot/drivers")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.blindSpotScore").value(notNullValue()))
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.items").isArray());

        mvc.perform(get("/api/v1/cnapp/blind-spot/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.blindSpotScore").value(notNullValue()))
                .andExpect(jsonPath("$.drivers").isArray())
                .andExpect(jsonPath("$.metrics").value(notNullValue()));
    }
}
