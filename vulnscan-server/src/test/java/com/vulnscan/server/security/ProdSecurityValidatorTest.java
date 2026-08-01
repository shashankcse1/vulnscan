package com.vulnscan.server.security;

import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.security.SecurityProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProdSecurityValidatorTest {

    @Test
    void rejectsEmptyPathRoots() {
        SecurityProperties sec = new SecurityProperties();
        sec.setApiKey("k");
        sec.setAllowedPathRoots(List.of());
        ProdSecurityValidator v = new ProdSecurityValidator(sec, new VulnScanProperties());
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> v.run(new DefaultApplicationArguments()));
        assertTrue(ex.getMessage().contains("allowed-path-roots"));
    }

    @Test
    void rejectsNoAuth() {
        SecurityProperties sec = new SecurityProperties();
        sec.setAllowedPathRoots(List.of("/data"));
        sec.setApiKey("");
        VulnScanProperties props = new VulnScanProperties();
        props.getAuth().setOidcIssuer("");
        ProdSecurityValidator v = new ProdSecurityValidator(sec, props);
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> v.run(new DefaultApplicationArguments()));
        assertTrue(ex.getMessage().contains("authentication"));
    }

    @Test
    void acceptsApiKeyAndRoots() {
        SecurityProperties sec = new SecurityProperties();
        sec.setApiKey("prod-key");
        sec.setAllowedPathRoots(List.of("/var/lib/vulnscan/workspaces,/tmp/allowed"));
        assertEquals(2, sec.getAllowedPathRoots().size());
        ProdSecurityValidator v = new ProdSecurityValidator(sec, new VulnScanProperties());
        assertDoesNotThrow(() -> v.run(new DefaultApplicationArguments()));
    }

    @Test
    void acceptsOidcOnly() {
        SecurityProperties sec = new SecurityProperties();
        sec.setApiKey("");
        sec.setAllowedPathRoots(List.of("/workspaces"));
        VulnScanProperties props = new VulnScanProperties();
        props.getAuth().setOidcIssuer("https://idp.example/realms/vulnscan");
        ProdSecurityValidator v = new ProdSecurityValidator(sec, props);
        assertDoesNotThrow(() -> v.run(new DefaultApplicationArguments()));
    }

    @Test
    void rejectsUnsignedSamlInProd() {
        SecurityProperties sec = new SecurityProperties();
        sec.setApiKey("");
        sec.setAllowedPathRoots(List.of("/workspaces"));
        VulnScanProperties props = new VulnScanProperties();
        props.getAuth().setSamlAllowUnsigned(true);
        ProdSecurityValidator v = new ProdSecurityValidator(sec, props);
        IllegalStateException ex = assertThrows(IllegalStateException.class,
                () -> v.run(new DefaultApplicationArguments()));
        assertTrue(ex.getMessage().contains("SAML_ALLOW_UNSIGNED"));
    }
}
