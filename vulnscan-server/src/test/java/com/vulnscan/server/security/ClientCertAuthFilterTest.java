package com.vulnscan.server.security;

import com.vulnscan.engine.security.SecurityProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ClientCertAuthFilterTest {

    @Test
    void allowsWhenMtlsDisabled() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setMtlsRequired(false);
        ClientCertAuthFilter filter = new ClientCertAuthFilter(props);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        assertEquals(200, res.getStatus() == 0 ? 200 : res.getStatus());
    }

    @Test
    void rejectsWhenRequiredAndNoCert() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setMtlsRequired(true);
        ClientCertAuthFilter filter = new ClientCertAuthFilter(props);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        assertEquals(401, res.getStatus());
    }

    @Test
    void acceptsIngressSuccessHeader() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setMtlsRequired(true);
        props.setMtlsAllowedDns(List.of("cn=ci-bot"));
        ClientCertAuthFilter filter = new ClientCertAuthFilter(props);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        req.addHeader("X-SSL-Client-Verify", "SUCCESS");
        req.addHeader("X-SSL-Client-DN", "CN=ci-bot,O=VulnScan");
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(req, res, chain);
        assertEquals(200, res.getStatus() == 0 ? 200 : res.getStatus());
        assertEquals(Boolean.TRUE, req.getAttribute(ClientCertAuthFilter.ATTR_VERIFIED));
    }

    @Test
    void rejectsDisallowedDn() throws Exception {
        SecurityProperties props = new SecurityProperties();
        props.setMtlsRequired(true);
        props.setMtlsAllowedDns(List.of("cn=prod-only"));
        ClientCertAuthFilter filter = new ClientCertAuthFilter(props);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/v1/scans");
        req.addHeader("X-SSL-Client-Verify", "SUCCESS");
        req.addHeader("X-SSL-Client-DN", "CN=ci-bot");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, new MockFilterChain());
        assertEquals(401, res.getStatus());
    }
}
