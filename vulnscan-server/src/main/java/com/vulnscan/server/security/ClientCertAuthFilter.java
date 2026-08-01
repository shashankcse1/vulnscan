package com.vulnscan.server.security;

import com.vulnscan.engine.security.SecurityProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;

/**
 * Wave 35 — ingress mTLS enforcement.
 * Trusts verified client certs presented by the Ingress (X-SSL-Client-*) or by the servlet container
 * (jakarta.servlet.request.X509Certificate). Does not replace API-key / SSO auth.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 5)
public class ClientCertAuthFilter extends OncePerRequestFilter {

    public static final String ATTR_CLIENT_DN = "vulnscan.mtls.clientDn";
    public static final String ATTR_VERIFIED = "vulnscan.mtls.verified";

    private final SecurityProperties securityProperties;

    public ClientCertAuthFilter(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!securityProperties.isMtlsRequired()) return true;
        String path = request.getRequestURI();
        if (!path.startsWith("/api/") && !path.startsWith("/actuator/")) return true;
        return path.startsWith("/actuator/health") || path.equals("/actuator/info");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        CertInfo info = resolve(request);
        if (info.verified && dnAllowed(info.dn)) {
            request.setAttribute(ATTR_VERIFIED, Boolean.TRUE);
            request.setAttribute(ATTR_CLIENT_DN, info.dn == null ? "" : info.dn);
            filterChain.doFilter(request, response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String reason = info.verified ? "Client certificate DN not allowlisted" : "Client certificate required (mTLS)";
        response.getOutputStream().write(
                ("{\"error\":\"" + reason + "\",\"cue\":\"Set VULNSCAN_MTLS_REQUIRED=false to disable\"}")
                        .getBytes(StandardCharsets.UTF_8));
    }

    public static CertInfo resolve(HttpServletRequest request) {
        String verify = header(request, "X-SSL-Client-Verify");
        if (verify == null) verify = header(request, "X-Client-Cert-Verified");
        String dn = header(request, "X-SSL-Client-DN");
        if (dn == null || dn.isBlank()) dn = header(request, "X-SSL-Client-Subject");
        if (dn == null || dn.isBlank()) dn = header(request, "X-SSL-Client-CN");
        if ("SUCCESS".equalsIgnoreCase(verify)) {
            return new CertInfo(true, dn == null || dn.isBlank() ? "verified" : dn);
        }
        Object attr = request.getAttribute("jakarta.servlet.request.X509Certificate");
        if (attr == null) attr = request.getAttribute("javax.servlet.request.X509Certificate");
        if (attr instanceof X509Certificate[] certs && certs.length > 0 && certs[0] != null) {
            return new CertInfo(true, certs[0].getSubjectX500Principal().getName());
        }
        return new CertInfo(false, dn);
    }

    private boolean dnAllowed(String dn) {
        List<String> allowed = securityProperties.getMtlsAllowedDns();
        if (allowed == null || allowed.isEmpty()) return true;
        if (dn == null || dn.isBlank()) return false;
        String lower = dn.toLowerCase(Locale.ROOT);
        for (String a : allowed) {
            if (a != null && !a.isBlank() && lower.contains(a.toLowerCase(Locale.ROOT))) return true;
        }
        return false;
    }

    private static String header(HttpServletRequest request, String name) {
        String v = request.getHeader(name);
        return v == null || v.isBlank() ? null : v.trim();
    }

    public record CertInfo(boolean verified, String dn) {}
}
