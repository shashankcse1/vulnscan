package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.server.security.OidcAuthCodeService;
import com.vulnscan.server.security.SamlAssertionValidator;
import com.vulnscan.server.security.SsoSessionStore;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SSO configuration + SAML ACS + Wave 21 OIDC auth-code lite.
 */
@RestController
@RequestMapping("/api/v1/auth")
public class SsoController {

    private static final Pattern NAME_ID = Pattern.compile(
            "<(?:saml2?:)?NameID[^>]*>([^<]+)</(?:saml2?:)?NameID>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ATTRIBUTE_ROLE = Pattern.compile(
            "(?i)AttributeValue[^>]*>(ADMIN|ANALYST|VIEWER)<");

    private final SsoSessionStore sessionStore;
    private final OidcAuthCodeService oidcAuthCodeService;
    private final String oidcIssuer;
    private final String oidcJwks;
    private final String oidcAudience;
    private final String samlEntityId;
    private final String samlAcs;
    private final String samlCertPem;
    private final boolean allowUnsigned;

    public SsoController(SsoSessionStore sessionStore,
                         OidcAuthCodeService oidcAuthCodeService,
                         VulnScanProperties properties) {
        this.sessionStore = sessionStore;
        this.oidcAuthCodeService = oidcAuthCodeService;
        VulnScanProperties.Auth auth = properties.getAuth() == null
                ? new VulnScanProperties.Auth() : properties.getAuth();
        this.oidcIssuer = firstNonBlank(env("VULNSCAN_OIDC_ISSUER", ""), auth.getOidcIssuer());
        String jwks = firstNonBlank(env("VULNSCAN_OIDC_JWKS", ""), auth.getOidcJwks());
        if (jwks.isBlank() && !this.oidcIssuer.isBlank()) {
            jwks = this.oidcIssuer.replaceAll("/$", "") + "/protocol/openid-connect/certs";
        }
        this.oidcJwks = jwks;
        this.oidcAudience = firstNonBlank(env("VULNSCAN_OIDC_AUDIENCE", ""), auth.getOidcAudience());
        this.samlEntityId = firstNonBlank(env("VULNSCAN_SAML_ENTITY_ID", ""), auth.getSamlEntityId(), "urn:vulnscan:sp");
        this.samlAcs = firstNonBlank(env("VULNSCAN_SAML_ACS", ""), auth.getSamlAcs(),
                "http://localhost:8080/api/v1/auth/saml/acs");
        this.samlCertPem = firstNonBlank(env("VULNSCAN_SAML_CERT_PEM", ""), auth.getSamlCertPem());
        this.allowUnsigned = Boolean.parseBoolean(env("VULNSCAN_SAML_ALLOW_UNSIGNED",
                String.valueOf(auth.isSamlAllowUnsigned())));
    }

    @GetMapping("/sso")
    public Map<String, Object> ssoConfig() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("oidcEnabled", !oidcIssuer.isBlank());
        m.put("oidcIssuer", oidcIssuer.isBlank() ? null : oidcIssuer);
        m.put("oidcJwks", oidcJwks.isBlank() ? null : oidcJwks);
        m.put("oidcAudience", oidcAudience.isBlank() ? null : oidcAudience);
        m.putAll(oidcAuthCodeService.configView());
        m.put("samlEnabled", !samlCertPem.isBlank() || allowUnsigned);
        m.put("samlSignatureValidation", !samlCertPem.isBlank());
        m.put("samlEntityId", samlEntityId);
        m.put("samlAcsUrl", samlAcs);
        m.put("samlMetadataUrl", "/api/v1/auth/saml/metadata");
        m.put("spaCallback", "/settings");
        m.put("onPremIdpHint", "Keycloak via docker compose — see deploy/keycloak/README.md");
        return m;
    }

    @GetMapping("/oidc/login")
    public ResponseEntity<?> oidcLogin(@RequestParam(value = "redirect", required = false) String redirect) {
        try {
            String loc = oidcAuthCodeService.beginLogin(redirect);
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(loc)).build();
        } catch (IllegalStateException e) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(Map.of("error", e.getMessage()));
        }
    }

    @GetMapping("/oidc/callback")
    public ResponseEntity<?> oidcCallback(@RequestParam(value = "code", required = false) String code,
                                          @RequestParam(value = "state", required = false) String state,
                                          @RequestParam(value = "error", required = false) String error,
                                          @RequestParam(value = "redirect", defaultValue = "true") boolean redirect) {
        if (error != null && !error.isBlank()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("error", "OIDC provider error: " + error));
        }
        try {
            Map<String, Object> body = oidcAuthCodeService.completeLogin(code, state);
            if (redirect) {
                String dest = String.valueOf(body.getOrDefault("spaRedirect", "/settings"));
                String loc = dest + (dest.contains("?") ? "&" : "?")
                        + "token=" + URLEncoder.encode(String.valueOf(body.get("token")), StandardCharsets.UTF_8)
                        + "&subject=" + URLEncoder.encode(String.valueOf(body.get("subject")), StandardCharsets.UTF_8)
                        + "&role=" + URLEncoder.encode(String.valueOf(body.get("role")), StandardCharsets.UTF_8);
                return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(loc)).build();
            }
            return ResponseEntity.ok(body);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY)
                    .body(Map.of("error", e.getMessage() == null ? "OIDC callback failed" : e.getMessage()));
        }
    }

    @GetMapping(value = "/saml/metadata", produces = MediaType.APPLICATION_XML_VALUE)
    public String samlMetadata() {
        return """
                <?xml version="1.0"?>
                <EntityDescriptor entityID="%s" xmlns="urn:oasis:names:tc:SAML:2.0:metadata">
                  <SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true"
                    protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                      Location="%s" index="0" isDefault="true"/>
                  </SPSSODescriptor>
                </EntityDescriptor>
                """.formatted(samlEntityId, samlAcs);
    }

    @PostMapping(value = "/saml/acs", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    public ResponseEntity<?> samlAcs(@RequestParam("SAMLResponse") String samlResponse,
                                     @RequestParam(value = "RelayState", required = false) String relayState,
                                     @RequestParam(value = "redirect", defaultValue = "true") boolean redirect) {
        if (samlCertPem.isBlank() && !allowUnsigned) {
            throw new IllegalStateException("SAML ACS disabled — set VULNSCAN_SAML_CERT_PEM or VULNSCAN_SAML_ALLOW_UNSIGNED=true");
        }
        String xml = decodeSaml(samlResponse);
        if (!samlCertPem.isBlank()) {
            SamlAssertionValidator.validateSigned(xml, samlCertPem, samlEntityId, samlAcs);
        } else if (!xml.contains("NameID") && !xml.contains("nameid")) {
            throw new IllegalArgumentException("Unsigned SAMLResponse missing NameID");
        }
        Matcher m = NAME_ID.matcher(xml);
        if (!m.find()) {
            throw new IllegalArgumentException("SAMLResponse missing NameID");
        }
        String subject = m.group(1).trim();
        Role role = Role.ANALYST;
        Matcher rm = ATTRIBUTE_ROLE.matcher(xml);
        if (rm.find()) {
            role = Role.valueOf(rm.group(1).toUpperCase());
        }
        String token = sessionStore.issue(subject, role, 8 * 3600, "SAML", samlEntityId, null);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", token);
        body.put("tokenType", "Bearer");
        body.put("subject", subject);
        body.put("role", role.name());
        body.put("protocol", "SAML");
        body.put("expiresIn", 8 * 3600);

        if (redirect) {
            String dest = sanitizeRelay(relayState);
            String loc = dest + (dest.contains("?") ? "&" : "?")
                    + "token=" + URLEncoder.encode(token, StandardCharsets.UTF_8)
                    + "&subject=" + URLEncoder.encode(subject, StandardCharsets.UTF_8)
                    + "&role=" + URLEncoder.encode(role.name(), StandardCharsets.UTF_8);
            return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(loc)).build();
        }
        return ResponseEntity.ok(body);
    }

    private static String sanitizeRelay(String relayState) {
        if (relayState == null || relayState.isBlank()) return "/settings";
        if (relayState.startsWith("/") && !relayState.startsWith("//") && !relayState.contains("://")) {
            return relayState;
        }
        return "/settings";
    }

    private String decodeSaml(String raw) {
        String decoded = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        byte[] bytes = Base64.getMimeDecoder().decode(decoded.replace(" ", "+"));
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static String env(String key, String def) {
        String v = System.getenv(key);
        return v == null || v.isBlank() ? def : v;
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) return v;
        }
        return "";
    }
}
