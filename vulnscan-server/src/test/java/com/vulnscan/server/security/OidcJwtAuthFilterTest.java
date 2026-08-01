package com.vulnscan.server.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.security.SecurityProperties;
import com.vulnscan.engine.tenant.TenantService;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.lang.reflect.Field;
import java.time.Instant;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Offline OIDC JWT verification (Keycloak-shaped issuer/audience/role claims).
 */
class OidcJwtAuthFilterTest {

    private RSAKey rsa;
    private static final String ISSUER = "http://localhost:8081/realms/vulnscan";

    @BeforeEach
    void keys() throws Exception {
        rsa = new RSAKeyGenerator(2048).keyID("test-key").generate();
    }

    @Test
    void acceptsValidJwtWithRoleAndAudience() throws Exception {
        ApiKeyAuthFilter filter = filterWithOidc("vulnscan-api");
        injectProcessor(filter, "vulnscan-api", ISSUER);
        String token = signJwt("analyst@vulnscan.local", "ANALYST", List.of("vulnscan-api"), ISSUER);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scanners");
        req.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
        verify(chain).doFilter(req, resp);
    }

    @Test
    void rejectsWrongAudience() throws Exception {
        ApiKeyAuthFilter filter = filterWithOidc("vulnscan-api");
        injectProcessor(filter, "vulnscan-api", ISSUER);
        String token = signJwt("analyst@vulnscan.local", "ANALYST", List.of("other-client"), ISSUER);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scanners");
        req.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
        assertEquals(401, resp.getStatus());
        verify(chain, never()).doFilter(req, resp);
    }

    @Test
    void rejectsWrongIssuer() throws Exception {
        ApiKeyAuthFilter filter = filterWithOidc("vulnscan-api");
        injectProcessor(filter, "vulnscan-api", ISSUER);
        String token = signJwt("analyst@vulnscan.local", "ANALYST", List.of("vulnscan-api"),
                "http://evil.example/realms/vulnscan");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scanners");
        req.addHeader("Authorization", "Bearer " + token);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
        assertEquals(401, resp.getStatus());
        verify(chain, never()).doFilter(req, resp);
    }

    private ApiKeyAuthFilter filterWithOidc(String audience) {
        SecurityProperties props = new SecurityProperties();
        props.setApiKey("");
        VulnScanProperties vs = new VulnScanProperties();
        VulnScanProperties.Auth auth = new VulnScanProperties.Auth();
        auth.setOidcIssuer(ISSUER);
        auth.setOidcJwks(ISSUER + "/protocol/openid-connect/certs");
        auth.setOidcAudience(audience);
        vs.setAuth(auth);
        return ApiKeyAuthFilter.forTests(props, mock(TenantService.class), new SsoSessionStore(), vs);
    }

    private void injectProcessor(ApiKeyAuthFilter filter, String audience, String issuer) throws Exception {
        ConfigurableJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(
                JWSAlgorithm.RS256, new ImmutableJWKSet<>(new JWKSet(rsa.toPublicJWK()))));
        Set<String> required = new HashSet<>(List.of("sub", "exp"));
        processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(
                audience,
                new JWTClaimsSet.Builder().issuer(issuer).build(),
                required));
        Field f = ApiKeyAuthFilter.class.getDeclaredField("jwtProcessor");
        f.setAccessible(true);
        f.set(filter, processor);
    }

    private String signJwt(String email, String role, List<String> audiences, String iss) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(email)
                .claim("email", email)
                .claim("vulnscan_role", role)
                .issuer(iss)
                .audience(audiences)
                .issueTime(new Date())
                .expirationTime(Date.from(Instant.now().plusSeconds(600)))
                .build();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsa.getKeyID()).build(),
                claims);
        jwt.sign(new RSASSASigner(rsa));
        return jwt.serialize();
    }
}
