package com.vulnscan.server.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 21 — browser OIDC authorization-code lite (Keycloak-shaped authorize + token).
 * Issues {@code sso_*} sessions like SAML ACS — not a full IdP SaaS login product.
 */
@Service
public class OidcAuthCodeService {

    private final SsoSessionStore sessionStore;
    private final String issuer;
    private final String jwks;
    private final String audience;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final String scopes;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private final ObjectMapper mapper = new ObjectMapper();
    private final ConcurrentHashMap<String, Pending> pending = new ConcurrentHashMap<>();
    private volatile ConfigurableJWTProcessor<SecurityContext> jwtProcessor;

    public OidcAuthCodeService(SsoSessionStore sessionStore, VulnScanProperties properties) {
        this.sessionStore = sessionStore;
        VulnScanProperties.Auth auth = properties.getAuth() == null
                ? new VulnScanProperties.Auth() : properties.getAuth();
        this.issuer = firstNonBlank(env("VULNSCAN_OIDC_ISSUER"), auth.getOidcIssuer());
        String j = firstNonBlank(env("VULNSCAN_OIDC_JWKS"), auth.getOidcJwks());
        if (j.isBlank() && !this.issuer.isBlank()) {
            j = this.issuer.replaceAll("/$", "") + "/protocol/openid-connect/certs";
        }
        this.jwks = j;
        this.audience = firstNonBlank(env("VULNSCAN_OIDC_AUDIENCE"), auth.getOidcAudience());
        this.clientId = firstNonBlank(env("VULNSCAN_OIDC_CLIENT_ID"), auth.getOidcClientId());
        this.clientSecret = firstNonBlank(env("VULNSCAN_OIDC_CLIENT_SECRET"), auth.getOidcClientSecret());
        this.redirectUri = firstNonBlank(env("VULNSCAN_OIDC_REDIRECT_URI"), auth.getOidcRedirectUri(),
                "http://localhost:8080/api/v1/auth/oidc/callback");
        this.scopes = firstNonBlank(env("VULNSCAN_OIDC_SCOPES"), auth.getOidcScopes(), "openid email profile");
    }

    public boolean authCodeEnabled() {
        return !issuer.isBlank() && !clientId.isBlank();
    }

    public Map<String, Object> configView() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("authCodeEnabled", authCodeEnabled());
        m.put("clientIdSet", !clientId.isBlank());
        m.put("redirectUri", redirectUri);
        m.put("scopes", scopes);
        m.put("loginPath", "/api/v1/auth/oidc/login");
        m.put("callbackPath", "/api/v1/auth/oidc/callback");
        m.put("cue", "OIDC auth-code lite — Keycloak-compatible; Wave 93 persisted sso_* sessions; no refresh-token / full IdP UX");
        return m;
    }

    public String beginLogin(String spaRedirect) {
        if (!authCodeEnabled()) {
            throw new IllegalStateException("OIDC auth-code disabled — set VULNSCAN_OIDC_ISSUER and VULNSCAN_OIDC_CLIENT_ID");
        }
        prune();
        String state = UUID.randomUUID().toString().replace("-", "");
        pending.put(state, new Pending(sanitizeSpa(spaRedirect), Instant.now().plus(Duration.ofMinutes(10))));
        String base = issuer.replaceAll("/$", "") + "/protocol/openid-connect/auth";
        return base
                + "?client_id=" + enc(clientId)
                + "&redirect_uri=" + enc(redirectUri)
                + "&response_type=code"
                + "&scope=" + enc(scopes)
                + "&state=" + enc(state);
    }

    public Map<String, Object> completeLogin(String code, String state) throws Exception {
        if (!authCodeEnabled()) {
            throw new IllegalStateException("OIDC auth-code disabled");
        }
        if (code == null || code.isBlank()) throw new IllegalArgumentException("code required");
        Pending p = state == null ? null : pending.remove(state);
        if (p == null || p.expires().isBefore(Instant.now())) {
            throw new IllegalArgumentException("invalid or expired OIDC state");
        }
        Map<String, Object> tokens = exchangeCode(code);
        String idToken = str(tokens.get("id_token"));
        if (idToken.isBlank()) idToken = str(tokens.get("access_token"));
        if (idToken.isBlank()) throw new IllegalStateException("token response missing id_token/access_token");

        JWTClaimsSet claims = verifyJwt(idToken);
        if (claims == null) throw new IllegalStateException("OIDC token JWT verification failed");
        String subject = claims.getStringClaim("email");
        if (subject == null || subject.isBlank()) subject = claims.getSubject();
        String roleClaim = claims.getStringClaim("role");
        if (roleClaim == null) roleClaim = claims.getStringClaim("vulnscan_role");
        Role role = parseRole(roleClaim);
        String token = sessionStore.issue(subject, role, 8 * 3600, "OIDC", issuer, null);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", token);
        out.put("tokenType", "Bearer");
        out.put("subject", subject);
        out.put("role", role.name());
        out.put("protocol", "OIDC");
        out.put("expiresIn", 8 * 3600);
        out.put("spaRedirect", p.spaRedirect());
        return out;
    }

    Map<String, Object> exchangeCode(String code) throws Exception {
        String tokenUrl = issuer.replaceAll("/$", "") + "/protocol/openid-connect/token";
        StringBuilder form = new StringBuilder();
        form.append("grant_type=authorization_code")
                .append("&code=").append(enc(code))
                .append("&redirect_uri=").append(enc(redirectUri))
                .append("&client_id=").append(enc(clientId));
        if (!clientSecret.isBlank()) {
            form.append("&client_secret=").append(enc(clientSecret));
        }
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(tokenUrl))
                .timeout(Duration.ofSeconds(20))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.toString()));
        if (!clientSecret.isBlank()) {
            String basic = Base64.getEncoder().encodeToString(
                    (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
            b.header("Authorization", "Basic " + basic);
        }
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 300) {
            throw new IllegalStateException("OIDC token endpoint " + resp.statusCode() + ": "
                    + truncate(resp.body(), 200));
        }
        JsonNode n = mapper.readTree(resp.body());
        Map<String, Object> m = new LinkedHashMap<>();
        n.fields().forEachRemaining(e -> m.put(e.getKey(),
                e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString()));
        return m;
    }

    private JWTClaimsSet verifyJwt(String token) {
        try {
            ConfigurableJWTProcessor<SecurityContext> processor = processor();
            if (processor == null) return null;
            return processor.process(token, null);
        } catch (Exception e) {
            return null;
        }
    }

    private ConfigurableJWTProcessor<SecurityContext> processor() throws Exception {
        if (jwtProcessor != null) return jwtProcessor;
        synchronized (this) {
            if (jwtProcessor != null) return jwtProcessor;
            if (jwks.isBlank()) return null;
            JWKSource<SecurityContext> keySource = new RemoteJWKSet<>(new URL(jwks));
            ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
            JWSKeySelector<SecurityContext> keySelector =
                    new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keySource);
            processor.setJWSKeySelector(keySelector);
            Set<String> required = new HashSet<>(List.of("sub", "exp"));
            JWTClaimsSet exact = issuer.isBlank()
                    ? new JWTClaimsSet.Builder().build()
                    : new JWTClaimsSet.Builder().issuer(issuer).build();
            String aud = audience.isBlank() ? clientId : audience;
            DefaultJWTClaimsVerifier<SecurityContext> verifier = aud.isBlank()
                    ? new DefaultJWTClaimsVerifier<>(exact, required)
                    : new DefaultJWTClaimsVerifier<>(aud, exact, required);
            processor.setJWTClaimsSetVerifier(verifier);
            this.jwtProcessor = processor;
            return processor;
        }
    }

    private void prune() {
        Instant now = Instant.now();
        pending.entrySet().removeIf(e -> e.getValue().expires().isBefore(now));
    }

    static String sanitizeSpa(String redirect) {
        if (redirect == null || redirect.isBlank()) return "/settings";
        if (redirect.startsWith("/") && !redirect.startsWith("//") && !redirect.contains("://")) {
            return redirect;
        }
        return "/settings";
    }

    private static Role parseRole(String raw) {
        if (raw == null || raw.isBlank()) return Role.ANALYST;
        try {
            return Role.valueOf(raw.trim().toUpperCase());
        } catch (Exception e) {
            return Role.ANALYST;
        }
    }

    private static String enc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    private static String truncate(String s, int n) {
        if (s == null) return "";
        return s.length() <= n ? s : s.substring(0, n);
    }

    private static String env(String key) {
        String v = System.getenv(key);
        return v == null ? "" : v.trim();
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) return v.trim();
        }
        return "";
    }

    private record Pending(String spaRedirect, Instant expires) {}
}
