package com.vulnscan.server.security;

import com.vulnscan.core.domain.Role;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class SsoSessionStore {

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public record Session(String subject, Role role, Instant expiresAt) {
        boolean valid() {
            return Instant.now().isBefore(expiresAt);
        }
    }

    public String issue(String subject, Role role, long ttlSeconds) {
        byte[] buf = new byte[24];
        random.nextBytes(buf);
        String token = "sso_" + Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
        sessions.put(token, new Session(subject, role == null ? Role.ANALYST : role,
                Instant.now().plusSeconds(ttlSeconds)));
        return token;
    }

    public Optional<Session> resolve(String token) {
        if (token == null || token.isBlank()) return Optional.empty();
        Session s = sessions.get(token);
        if (s == null || !s.valid()) {
            sessions.remove(token);
            return Optional.empty();
        }
        return Optional.of(s);
    }
}
