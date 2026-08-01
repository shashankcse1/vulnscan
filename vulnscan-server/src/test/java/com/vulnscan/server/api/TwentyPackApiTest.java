package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:twentypack;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class TwentyPackApiTest {

    @Autowired MockMvc mvc;

    @Test
    void briefAndSampleEndpointsOk() throws Exception {
        mvc.perform(get("/api/v1/cnapp/twenty/brief").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.capabilityCount").value(20))
                .andExpect(jsonPath("$.capabilities", hasSize(20)))
                .andExpect(jsonPath("$.cue").exists());

        mvc.perform(get("/api/v1/cnapp/twenty/cloud/public-db-no-private-link")
                        .header("X-API-Key", "test-key")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cue").exists())
                .andExpect(jsonPath("$.items").isArray());

        mvc.perform(get("/api/v1/cnapp/twenty/program/apps-without-owner-coverage")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").exists());
    }

    @Test
    void outboundTicketCommentLocal() throws Exception {
        mvc.perform(post("/api/v1/integrations/tickets/VS-TEST01/comment")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"body\":\"Wave 24 comment\",\"provider\":\"local\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ticketKey").value("VS-TEST01"))
                .andExpect(jsonPath("$.recorded").value(true));
    }
}
