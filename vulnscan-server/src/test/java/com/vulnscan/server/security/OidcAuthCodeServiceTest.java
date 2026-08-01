package com.vulnscan.server.security;

import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OidcAuthCodeServiceTest {

    @Test
    void disabledWithoutClientId() {
        VulnScanProperties props = new VulnScanProperties();
        props.getAuth().setOidcIssuer("http://localhost:8081/realms/vulnscan");
        OidcAuthCodeService svc = new OidcAuthCodeService(new SsoSessionStore(), props);
        assertFalse(svc.authCodeEnabled());
        assertThrows(IllegalStateException.class, () -> svc.beginLogin("/settings"));
    }

    @Test
    void beginLoginBuildsAuthorizeUrl() {
        VulnScanProperties props = new VulnScanProperties();
        props.getAuth().setOidcIssuer("http://localhost:8081/realms/vulnscan");
        props.getAuth().setOidcClientId("vulnscan-spa");
        props.getAuth().setOidcRedirectUri("http://localhost:8080/api/v1/auth/oidc/callback");
        OidcAuthCodeService svc = new OidcAuthCodeService(new SsoSessionStore(), props);
        assertTrue(svc.authCodeEnabled());
        String url = svc.beginLogin("/settings");
        assertTrue(url.contains("/protocol/openid-connect/auth"));
        assertTrue(url.contains("client_id=vulnscan-spa"));
        assertTrue(url.contains("response_type=code"));
        assertTrue(url.contains("state="));
    }

    @Test
    void sanitizeSpaRejectsExternal() {
        assertEquals("/settings", OidcAuthCodeService.sanitizeSpa("https://evil.example/phish"));
        assertEquals("/overview", OidcAuthCodeService.sanitizeSpa("/overview"));
    }

    @Test
    void callbackRejectsBadState() {
        VulnScanProperties props = new VulnScanProperties();
        props.getAuth().setOidcIssuer("http://localhost:8081/realms/vulnscan");
        props.getAuth().setOidcClientId("vulnscan-spa");
        OidcAuthCodeService svc = new OidcAuthCodeService(new SsoSessionStore(), props);
        assertThrows(IllegalArgumentException.class, () -> svc.completeLogin("code", "nope"));
    }
}
