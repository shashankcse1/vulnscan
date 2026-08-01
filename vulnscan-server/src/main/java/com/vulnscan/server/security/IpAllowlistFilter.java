package com.vulnscan.server.security;

import com.vulnscan.engine.security.CidrMatcher;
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
import java.util.List;

/** Wave 33 — optional API IP allowlist (empty = allow all). */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class IpAllowlistFilter extends OncePerRequestFilter {

    private final SecurityProperties securityProperties;

    public IpAllowlistFilter(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        if (!path.startsWith("/api/") && !path.startsWith("/actuator/")) return true;
        return path.startsWith("/actuator/health") || path.equals("/actuator/info");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        List<String> cidrs = securityProperties.getAllowedCidrs();
        if (cidrs == null || cidrs.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }
        String ip = clientIp(request);
        if (CidrMatcher.isAllowed(ip, cidrs)) {
            filterChain.doFilter(request, response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getOutputStream().write(
                ("{\"error\":\"Client IP not allowlisted\",\"ip\":\"" + ip.replace("\"", "") + "\"}")
                        .getBytes(StandardCharsets.UTF_8));
    }

    static String clientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr() == null ? "" : request.getRemoteAddr();
    }
}
