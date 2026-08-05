package com.vulnscan.server.security;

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
import com.vulnscan.engine.security.ApiTokenService;
import com.vulnscan.engine.security.SecurityProperties;
import com.vulnscan.engine.tenant.TenantContextHolder;
import com.vulnscan.engine.tenant.TenantService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Accepts X-API-Key (env bootstrap or Wave 30 hashed DB tokens), SSO session Bearer ({@code sso_*}),
 * or OIDC JWT when issuer is configured.
 * OIDC settings prefer env vars, then {@link VulnScanProperties.Auth} (on-prem Keycloak via compose).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 20)
public class ApiKeyAuthFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(ApiKeyAuthFilter.class);

    private final SecurityProperties securityProperties;
    private final TenantService tenantService;
    private final SsoSessionStore ssoSessionStore;
    private final ApiTokenService apiTokenService;
    private final String oidcIssuer;
    private final String oidcJwks;
    private final String oidcAudience;
    private final boolean samlEnabled;
    private volatile ConfigurableJWTProcessor<SecurityContext> jwtProcessor;

    @Autowired
    public ApiKeyAuthFilter(SecurityProperties securityProperties,
                            TenantService tenantService,
                            SsoSessionStore ssoSessionStore,
                            VulnScanProperties properties,
                            @Autowired(required = false) ApiTokenService apiTokenService) {
        this.securityProperties = securityProperties;
        this.tenantService = tenantService;
        this.ssoSessionStore = ssoSessionStore;
        this.apiTokenService = apiTokenService;
        VulnScanProperties.Auth auth = properties == null || properties.getAuth() == null
                ? new VulnScanProperties.Auth() : properties.getAuth();
        this.oidcIssuer = firstNonBlank(env("VULNSCAN_OIDC_ISSUER"), auth.getOidcIssuer());
        String jwks = firstNonBlank(env("VULNSCAN_OIDC_JWKS"), auth.getOidcJwks());
        if (jwks.isBlank() && !this.oidcIssuer.isBlank()) {
            jwks = this.oidcIssuer.replaceAll("/$", "") + "/protocol/openid-connect/certs";
        }
        this.oidcJwks = jwks;
        this.oidcAudience = firstNonBlank(env("VULNSCAN_OIDC_AUDIENCE"), auth.getOidcAudience());
        String cert = firstNonBlank(env("VULNSCAN_SAML_CERT_PEM"), auth.getSamlCertPem());
        boolean allowUnsigned = Boolean.parseBoolean(firstNonBlank(
                env("VULNSCAN_SAML_ALLOW_UNSIGNED"), String.valueOf(auth.isSamlAllowUnsigned())));
        this.samlEnabled = !cert.isBlank() || allowUnsigned;
        if (!securityProperties.apiKeyRequired() && this.oidcIssuer.isBlank() && !this.samlEnabled) {
            log.warn("No auth configured (VULNSCAN_API_KEY / VULNSCAN_OIDC_ISSUER / VULNSCAN_SAML_CERT_PEM all "
                    + "unset) — every request will be treated as anonymous ADMIN. Fine for local/dev, "
                    + "never for prod (ProdSecurityValidator fails startup there).");
        }
    }

    /** Test helper when properties bean is not needed. */
    static ApiKeyAuthFilter forTests(SecurityProperties securityProperties,
                                     TenantService tenantService,
                                     SsoSessionStore ssoSessionStore) {
        return new ApiKeyAuthFilter(securityProperties, tenantService, ssoSessionStore,
                new VulnScanProperties(), null);
    }

    /** Test helper with explicit OIDC settings. */
    static ApiKeyAuthFilter forTests(SecurityProperties securityProperties,
                                     TenantService tenantService,
                                     SsoSessionStore ssoSessionStore,
                                     VulnScanProperties properties) {
        return new ApiKeyAuthFilter(securityProperties, tenantService, ssoSessionStore, properties, null);
    }

    /** Test helper with DB token service (Wave 30). */
    static ApiKeyAuthFilter forTests(SecurityProperties securityProperties,
                                     TenantService tenantService,
                                     SsoSessionStore ssoSessionStore,
                                     ApiTokenService apiTokenService) {
        return new ApiKeyAuthFilter(securityProperties, tenantService, ssoSessionStore,
                new VulnScanProperties(), apiTokenService);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        if (!path.startsWith("/api/") && !path.startsWith("/actuator/")) {
            return true;
        }
        // Wave 139 — anonymous GET for CRA public transparency pages (Art.13/14 lite)
        // Wave 144 — narrow anonymous POST for public CVD reporter intake only
        if (path.startsWith("/api/v1/public/cra")) {
            if ("GET".equalsIgnoreCase(request.getMethod())) {
                return true;
            }
            if ("POST".equalsIgnoreCase(request.getMethod())
                    && path.equals("/api/v1/public/cra/report")) {
                return true;
            }
        }
        return path.startsWith("/actuator/health") || path.equals("/actuator/info") || path.equals("/error")
                || path.equals("/api/v1/auth/sso") || path.equals("/api/v1/auth/saml/metadata")
                || path.equals("/api/v1/auth/saml/acs")
                || path.equals("/api/v1/auth/oidc/login")
                || path.equals("/api/v1/auth/oidc/callback")
                || path.equals("/api/v1/billing/webhook")
                || path.equals("/api/v1/integrations/jira/webhook")
                || path.equals("/api/v1/integrations/tickets/webhook");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        try {
            String subject;
            Role role;

            String apiKeyHeader = request.getHeader("X-API-Key");
            String auth = request.getHeader("Authorization");
            String bearer = null;
            if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
                bearer = auth.substring(7).trim();
            }

            boolean authConfigured = securityProperties.apiKeyRequired() || !oidcIssuer.isBlank() || samlEnabled;
            UUID tokenBoundTenant = null;

            Optional<ApiTokenService.ResolvedToken> dbTok =
                    resolveDbToken(firstNonBlank(apiKeyHeader, bearer));

            if (securityProperties.apiKeyRequired()
                    && (constantTimeEquals(apiKeyHeader, securityProperties.getApiKey())
                    || constantTimeEquals(bearer, securityProperties.getApiKey()))) {
                subject = "api-key";
                role = Role.ADMIN;
            } else if (dbTok.isPresent()) {
                ApiTokenService.ResolvedToken tok = dbTok.get();
                subject = tok.subject();
                role = tok.role();
                tokenBoundTenant = tok.tenantId();
            } else if (bearer != null && bearer.startsWith("sso_")) {
                var session = ssoSessionStore.resolve(bearer);
                if (session.isEmpty()) {
                    unauthorized(response);
                    return;
                }
                subject = session.get().subject();
                role = session.get().role();
            } else if (bearer != null && bearer.chars().filter(ch -> ch == '.').count() == 2 && !oidcIssuer.isBlank()) {
                JWTClaimsSet claims = validateJwt(bearer);
                if (claims == null) {
                    unauthorized(response);
                    return;
                }
                try {
                    subject = claims.getStringClaim("email");
                    if (subject == null || subject.isBlank()) subject = claims.getSubject();
                    String roleClaim = claims.getStringClaim("role");
                    if (roleClaim == null) roleClaim = claims.getStringClaim("vulnscan_role");
                    role = parseRole(roleClaim);
                } catch (java.text.ParseException e) {
                    unauthorized(response);
                    return;
                }
            } else if (authConfigured) {
                unauthorized(response);
                return;
            } else {
                subject = "anonymous";
                role = Role.ADMIN;
            }

            UUID tenantId = tokenBoundTenant;
            String tenantHeader = request.getHeader("X-Tenant-Id");
            if (tenantHeader != null && !tenantHeader.isBlank()) {
                try {
                    UUID headerTenant = UUID.fromString(tenantHeader.trim());
                    if (tokenBoundTenant != null && !tokenBoundTenant.equals(headerTenant)) {
                        forbidden(response, "Token is bound to a different tenant");
                        return;
                    }
                    tenantId = headerTenant;
                } catch (IllegalArgumentException e) {
                    badRequest(response, "Invalid X-Tenant-Id");
                    return;
                }
                if (!tenantService.exists(tenantId)) {
                    badRequest(response, "Unknown X-Tenant-Id");
                    return;
                }
                // Control-plane env API key may assume any tenant for metering (single-tenant VPC ops).
                // Wave 30 DB tokens with a bound tenant are already scoped; ADMIN unbound tokens act as ops.
                // SSO/OIDC subjects must be members; role becomes the membership role.
                boolean opsKey = ("api-key".equals(subject) && role == Role.ADMIN)
                        || (subject != null && subject.startsWith("api-token:") && role == Role.ADMIN
                        && tokenBoundTenant == null);
                if (!opsKey && (subject == null || !subject.startsWith("api-token:"))) {
                    if (!tenantService.isMember(tenantId, subject)) {
                        forbidden(response, "Not a member of tenant " + tenantId);
                        return;
                    }
                    role = tenantService.resolveRole(tenantId, subject);
                }
            } else if (tokenBoundTenant != null) {
                tenantId = tokenBoundTenant;
            }
            AuthContext.set(subject, role, tenantId);
            TenantContextHolder.set(tenantId);
            filterChain.doFilter(request, response);
        } finally {
            AuthContext.clear();
            TenantContextHolder.clear();
        }
    }

    private JWTClaimsSet validateJwt(String token) {
        try {
            ConfigurableJWTProcessor<SecurityContext> processor = jwtProcessor();
            if (processor == null) return null;
            return processor.process(token, null);
        } catch (Exception e) {
            return null;
        }
    }

    private ConfigurableJWTProcessor<SecurityContext> jwtProcessor() throws Exception {
        if (jwtProcessor != null) return jwtProcessor;
        synchronized (this) {
            if (jwtProcessor != null) return jwtProcessor;
            if (oidcJwks.isBlank()) return null;
            JWKSource<SecurityContext> keySource = new RemoteJWKSet<>(new URL(oidcJwks));
            ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
            JWSKeySelector<SecurityContext> keySelector =
                    new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keySource);
            processor.setJWSKeySelector(keySelector);
            Set<String> required = new HashSet<>(List.of("sub", "exp"));
            JWTClaimsSet exact = oidcIssuer.isBlank()
                    ? new JWTClaimsSet.Builder().build()
                    : new JWTClaimsSet.Builder().issuer(oidcIssuer).build();
            DefaultJWTClaimsVerifier<SecurityContext> verifier = oidcAudience.isBlank()
                    ? new DefaultJWTClaimsVerifier<>(exact, required)
                    : new DefaultJWTClaimsVerifier<>(oidcAudience, exact, required);
            processor.setJWTClaimsSetVerifier(verifier);
            this.jwtProcessor = processor;
            return processor;
        }
    }

    private Optional<ApiTokenService.ResolvedToken> resolveDbToken(String presented) {
        if (apiTokenService == null || presented == null || presented.isBlank()) {
            return Optional.empty();
        }
        if (presented.startsWith("sso_")) return Optional.empty();
        if (presented.chars().filter(ch -> ch == '.').count() == 2) return Optional.empty();
        try {
            return apiTokenService.authenticate(presented);
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private Role parseRole(String raw) {
        if (raw == null || raw.isBlank()) return Role.ANALYST;
        try {
            return Role.valueOf(raw.trim().toUpperCase());
        } catch (Exception e) {
            return Role.ANALYST;
        }
    }

    private void unauthorized(HttpServletResponse response) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getOutputStream().write("{\"error\":\"Unauthorized\"}".getBytes(StandardCharsets.UTF_8));
    }

    private void forbidden(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String body = "{\"error\":\"" + (message == null ? "Forbidden" : message.replace("\"", "'")) + "\"}";
        response.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    private void badRequest(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String body = "{\"error\":\"" + (message == null ? "Bad request" : message.replace("\"", "'")) + "\"}";
        response.getOutputStream().write(body.getBytes(StandardCharsets.UTF_8));
    }

    private boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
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
}
