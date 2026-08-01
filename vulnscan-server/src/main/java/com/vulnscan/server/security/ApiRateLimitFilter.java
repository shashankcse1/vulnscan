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
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** Wave 33 — simple per-IP sliding window rate limit (0 = disabled). */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 15)
public class ApiRateLimitFilter extends OncePerRequestFilter {

    private final SecurityProperties securityProperties;
    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();

    public ApiRateLimitFilter(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (securityProperties.getApiRateLimitPerMinute() <= 0) return true;
        String path = request.getRequestURI();
        if (!path.startsWith("/api/") && !path.startsWith("/actuator/")) return true;
        return path.startsWith("/actuator/health") || path.equals("/actuator/info");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        int limit = securityProperties.getApiRateLimitPerMinute();
        String key = IpAllowlistFilter.clientIp(request);
        long minute = System.currentTimeMillis() / 60_000L;
        Window w = windows.compute(key, (k, prev) -> {
            if (prev == null || prev.minute != minute) return new Window(minute, new AtomicInteger(0));
            return prev;
        });
        int n = w.count.incrementAndGet();
        if (n > limit) {
            response.setStatus(429);
            response.setHeader("Retry-After", "60");
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getOutputStream().write(
                    "{\"error\":\"Rate limit exceeded\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        // opportunistic prune
        if (windows.size() > 10_000) {
            for (Map.Entry<String, Window> e : windows.entrySet()) {
                if (e.getValue().minute < minute - 1) windows.remove(e.getKey(), e.getValue());
            }
        }
        filterChain.doFilter(request, response);
    }

    private record Window(long minute, AtomicInteger count) {}
}
