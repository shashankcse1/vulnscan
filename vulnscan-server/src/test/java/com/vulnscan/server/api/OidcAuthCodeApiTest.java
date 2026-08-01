package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:oidcauthcode;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=",
        "vulnscan.builtin.license-policy=",
        "vulnscan.auth.oidc-issuer=http://localhost:8081/realms/vulnscan",
        "vulnscan.auth.oidc-client-id=vulnscan-spa",
        "vulnscan.auth.oidc-redirect-uri=http://localhost:8080/api/v1/auth/oidc/callback"
})
class OidcAuthCodeApiTest {

    @Autowired MockMvc mvc;

    @Test
    void ssoConfigExposesAuthCodeAndLoginRedirects() throws Exception {
        mvc.perform(get("/api/v1/auth/sso"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.oidcEnabled").value(true))
                .andExpect(jsonPath("$.authCodeEnabled").value(true))
                .andExpect(jsonPath("$.loginPath").value("/api/v1/auth/oidc/login"));

        mvc.perform(get("/api/v1/auth/oidc/login").param("redirect", "/settings"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", containsString("/protocol/openid-connect/auth")))
                .andExpect(header().string("Location", containsString("client_id=vulnscan-spa")));
    }

    @Test
    void callbackRejectsMissingState() throws Exception {
        mvc.perform(get("/api/v1/auth/oidc/callback").param("code", "x"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
    }
}
