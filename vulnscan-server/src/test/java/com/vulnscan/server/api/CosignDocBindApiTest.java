package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:cosign299;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class CosignDocBindApiTest {

    @Autowired MockMvc mvc;

    @Test
    void bindImageRefLabStub() throws Exception {
        mvc.perform(post("/api/v1/compliance/cra/doc/cosign-bind")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"imageRef\":\"ghcr.io/vulnscan/demo:1.0.0\",\"dryRun\":true,\"verify\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cosignDocBind.provenanceHash").value(notNullValue()))
                .andExpect(jsonPath("$.cosignDocBind.cosignVerified").exists())
                .andExpect(jsonPath("$.cosignDocBind.docAttach").exists())
                .andExpect(jsonPath("$.cosignDocBind.wave").value(299))
                .andExpect(jsonPath("$.cosignDocBind.cue").value(notNullValue()));
    }
}
