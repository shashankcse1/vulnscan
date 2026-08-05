package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.notNullValue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Wave 202 — anonymized evaluator evidence pack. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu202;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuReferenceExportApiTest {

    @Autowired MockMvc mvc;

    @Test
    void referenceExportReturnsAnonymizedBundle() throws Exception {
        mvc.perform(post("/api/v1/compliance/eu/path/reference-export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euPath.format").value("EU_REFERENCE_EVALUATOR_BUNDLE"))
                .andExpect(jsonPath("$.euPath.wave").value(202))
                .andExpect(jsonPath("$.euPath.disclaimer").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.path").value(notNullValue()))
                .andExpect(jsonPath("$.euPath.articleScore").value(notNullValue()));
    }
}
