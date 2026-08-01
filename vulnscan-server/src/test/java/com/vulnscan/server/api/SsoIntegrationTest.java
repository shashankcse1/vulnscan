package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * On-prem SSO path without Keycloak: unsigned SAML ACS → sso_* session → API access.
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:ssoit;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=",
        "vulnscan.auth.saml-allow-unsigned=true",
        "vulnscan.auth.saml-entity-id=urn:vulnscan:sp",
        "vulnscan.auth.saml-acs=http://localhost:8080/api/v1/auth/saml/acs",
        "vulnscan.auth.oidc-issuer=",
        "vulnscan.builtin.license-policy="
})
class SsoIntegrationTest {

    @Autowired MockMvc mvc;

    @Test
    void ssoConfigExposesOnPremHints() throws Exception {
        mvc.perform(get("/api/v1/auth/sso"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.samlEnabled").value(true))
                .andExpect(jsonPath("$.samlAcsUrl").exists())
                .andExpect(jsonPath("$.samlMetadataUrl").value("/api/v1/auth/saml/metadata"))
                .andExpect(jsonPath("$.onPremIdpHint").exists());
    }

    @Test
    void samlMetadataIsPublicXml() throws Exception {
        mvc.perform(get("/api/v1/auth/saml/metadata"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", org.hamcrest.Matchers.containsString("xml")));
    }

    @Test
    void unsignedSamlAcsIssuesSessionAndAuthorizesApi() throws Exception {
        String assertion = """
                <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
                  <saml:Assertion>
                    <saml:Subject>
                      <saml:NameID>analyst@vulnscan.local</saml:NameID>
                    </saml:Subject>
                    <saml:AttributeStatement>
                      <saml:Attribute Name="Role">
                        <saml:AttributeValue>ANALYST</saml:AttributeValue>
                      </saml:Attribute>
                    </saml:AttributeStatement>
                  </saml:Assertion>
                </samlp:Response>
                """;
        String b64 = Base64.getEncoder().encodeToString(assertion.getBytes(StandardCharsets.UTF_8));

        MvcResult acs = mvc.perform(post("/api/v1/auth/saml/acs")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("SAMLResponse", b64)
                        .param("redirect", "false"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").exists())
                .andExpect(jsonPath("$.subject").value("analyst@vulnscan.local"))
                .andExpect(jsonPath("$.role").value("ANALYST"))
                .andReturn();

        String body = acs.getResponse().getContentAsString();
        Matcher m = Pattern.compile("\"token\"\\s*:\\s*\"([^\"]+)\"").matcher(body);
        assertTrue(m.find());
        String token = m.group(1);
        assertTrue(token.startsWith("sso_"));

        mvc.perform(get("/api/v1/scanners").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))));
    }

    @Test
    void invalidSsoBearerIsUnauthorized() throws Exception {
        mvc.perform(get("/api/v1/scanners").header("Authorization", "Bearer sso_not-a-real-session"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void samlAcsRedirectSanitizesRelayState() throws Exception {
        String assertion = """
                <Response><NameID>admin@vulnscan.local</NameID>
                <AttributeValue>ADMIN</AttributeValue></Response>
                """;
        String b64 = Base64.getEncoder().encodeToString(assertion.getBytes(StandardCharsets.UTF_8));
        mvc.perform(post("/api/v1/auth/saml/acs")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("SAMLResponse", b64)
                        .param("RelayState", "https://evil.example/phish")
                        .param("redirect", "true"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", org.hamcrest.Matchers.startsWith("/settings?")));
    }
}
