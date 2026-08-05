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

/** Wave 183 — counsel-ready language pack lite. DISCLAIMER: not legal advice. */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:eu183;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class EuCounselPackApiTest {

    @Autowired MockMvc mvc;

    @Test
    void packAndExportFlow() throws Exception {
        mvc.perform(get("/api/v1/compliance/eu/counsel-pack")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.disclaimer").value("not legal advice"))
                .andExpect(jsonPath("$.euCounselPack.articleCount").value(greaterThanOrEqualTo(9)))
                .andExpect(jsonPath("$.euCounselPack.articles[0].code").value(notNullValue()))
                .andExpect(jsonPath("$.euCounselPack.articles[0].content").value(notNullValue()))
                .andExpect(jsonPath("$.euCounselPack.wave").value(287))
                .andExpect(jsonPath("$.euCounselPack.lang").value("en"));

        // Wave 287 — missing MD files now populated; DE locale fallback
        mvc.perform(get("/api/v1/compliance/eu/counsel-pack?lang=de")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.lang").value("de"))
                .andExpect(jsonPath("$.euCounselPack.availableLanguages").isArray())
                .andExpect(jsonPath("$.euCounselPack.articles[?(@.code=='CRA-Art11')][0].content").value(notNullValue()))
                .andExpect(jsonPath("$.euCounselPack.articles[?(@.code=='NIS2-Art21')][0].content").value(notNullValue()))
                .andExpect(jsonPath("$.euCounselPack.articles[?(@.code=='DORA-Art5')][0].content").value(notNullValue()));

        mvc.perform(get("/api/v1/compliance/eu/counsel-pack/export")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.export.format").value("EU_COUNSEL_PACK_EXPORT"))
                .andExpect(jsonPath("$.euCounselPack.export.disclaimer").value("not legal advice"))
                .andExpect(jsonPath("$.euCounselPack.wave").value(287));

        mvc.perform(post("/api/v1/compliance/eu/counsel-pack/gap-brief")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.euCounselPack.disclaimer").value("not legal advice"))
                .andExpect(jsonPath("$.euCounselPack.memoMarkdown").value(notNullValue()))
                .andExpect(jsonPath("$.euCounselPack.gaps").isArray())
                .andExpect(jsonPath("$.euCounselPack.wave").value(282));
    }
}
