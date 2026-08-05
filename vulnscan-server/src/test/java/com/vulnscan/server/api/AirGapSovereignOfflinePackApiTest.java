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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:airgap305;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class AirGapSovereignOfflinePackApiTest {

    @Autowired MockMvc mvc;

    @Test
    void planBuildVerifySovereignPack() throws Exception {
        mvc.perform(get("/api/v1/integrations/airgap/sovereign-pack/plan")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignPack.domainCount").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.sovereignPack.wave").value(305));

        mvc.perform(post("/api/v1/integrations/airgap/sovereign-pack/build")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":false,\"forceSeed\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignPack.manifest.packDigest").isString())
                .andExpect(jsonPath("$.sovereignPack.domainCount").value(greaterThanOrEqualTo(3)));

        mvc.perform(post("/api/v1/integrations/airgap/sovereign-pack/verify")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"dryRun\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sovereignPack.passed").value(true));
    }
}
