package com.vulnscan.server.security;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.security.SecurityProperties;
import com.vulnscan.engine.tenant.TenantService;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ApiKeyAuthFilterTest {

    @Test
    void rejectsWrongKey() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setApiKey("expected");
        ApiKeyAuthFilter filter = ApiKeyAuthFilter.forTests(props, mock(TenantService.class), new SsoSessionStore());
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        req.addHeader("X-API-Key", "wrong");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
        assertEquals(401, resp.getStatus());
        verify(chain, never()).doFilter(req, resp);
    }

    @Test
    void acceptsCorrectKey() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setApiKey("expected");
        ApiKeyAuthFilter filter = ApiKeyAuthFilter.forTests(props, mock(TenantService.class), new SsoSessionStore());
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        req.addHeader("X-API-Key", "expected");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
        verify(chain).doFilter(req, resp);
    }

    @Test
    void ssoNonMemberForbiddenForTenantHeader() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setApiKey(""); // auth via SSO session
        TenantService tenants = mock(TenantService.class);
        UUID tenantId = UUID.randomUUID();
        when(tenants.exists(tenantId)).thenReturn(true);
        when(tenants.isMember(eq(tenantId), eq("alice@example.com"))).thenReturn(false);

        SsoSessionStore store = new SsoSessionStore();
        String token = store.issue("alice@example.com", Role.ANALYST, 3600);

        ApiKeyAuthFilter filter = ApiKeyAuthFilter.forTests(props, tenants, store);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        req.addHeader("Authorization", "Bearer " + token);
        req.addHeader("X-Tenant-Id", tenantId.toString());
        MockHttpServletResponse resp = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        filter.doFilter(req, resp, chain);
        assertEquals(403, resp.getStatus());
        verify(chain, never()).doFilter(req, resp);
    }

    /**
     * Documents/asserts the anonymous-ADMIN "open mode" behavior: when no API key, OIDC issuer,
     * or SAML cert is configured (the constructor logs a WARN in this case — see
     * {@code README.md} "Security" section), requests still flow through with
     * subject=anonymous/role=ADMIN rather than being rejected. This is intentional for
     * local/dev/test use and is fenced off in production by {@code ProdSecurityValidator},
     * which fails startup when the {@code prod} profile is active and no auth is configured.
     */
    @Test
    void openModeStillWorksWhenNoAuthConfigured() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setApiKey(""); // no API key, no OIDC issuer, no SAML cert => "anonymous ADMIN" mode
        ApiKeyAuthFilter filter = ApiKeyAuthFilter.forTests(props, mock(TenantService.class), new SsoSessionStore());
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        MockHttpServletResponse resp = new MockHttpServletResponse();
        final String[] subject = new String[1];
        final Role[] role = new Role[1];
        FilterChain chain = (r, s) -> {
            subject[0] = AuthContext.subject();
            role[0] = AuthContext.role();
        };
        filter.doFilter(req, resp, chain);
        assertEquals(200, resp.getStatus()); // MockHttpServletResponse defaults to 200 when unset
        assertEquals("anonymous", subject[0]);
        assertEquals(Role.ADMIN, role[0]);
    }

    @Test
    void ssoMemberUsesMembershipRole() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setApiKey("");
        TenantService tenants = mock(TenantService.class);
        UUID tenantId = UUID.randomUUID();
        when(tenants.exists(tenantId)).thenReturn(true);
        when(tenants.isMember(eq(tenantId), eq("bob@example.com"))).thenReturn(true);
        when(tenants.resolveRole(eq(tenantId), eq("bob@example.com"))).thenReturn(Role.VIEWER);

        SsoSessionStore store = new SsoSessionStore();
        String token = store.issue("bob@example.com", Role.ANALYST, 3600);

        ApiKeyAuthFilter filter = ApiKeyAuthFilter.forTests(props, tenants, store);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        req.addHeader("Authorization", "Bearer " + token);
        req.addHeader("X-Tenant-Id", tenantId.toString());
        MockHttpServletResponse resp = new MockHttpServletResponse();
        final Role[] seen = new Role[1];
        FilterChain chain = (r, s) -> seen[0] = AuthContext.role();
        filter.doFilter(req, resp, chain);
        assertEquals(200, resp.getStatus() == 0 ? 200 : resp.getStatus());
        assertEquals(Role.VIEWER, seen[0]);
    }
}
