package com.vulnscan.server.security;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.SsoSessionEntity;
import com.vulnscan.core.entity.SsoSessionEventEntity;
import com.vulnscan.core.repository.SsoSessionEventRepository;
import com.vulnscan.core.repository.SsoSessionRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 21 SSO sessions + Wave 93 persisted control-plane (hash-only).
 * Relying-party session store — not a full IdP.
 */
@Component
public class SsoSessionStore {

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final SsoSessionRepository sessionRepository;
    private final SsoSessionEventRepository eventRepository;

    public record Session(String subject, Role role, Instant expiresAt,
                          UUID id, String protocol, String issuer) {
        boolean valid() {
            return Instant.now().isBefore(expiresAt);
        }
    }

    /** Unit-test / legacy no-arg — memory-only when repositories absent. */
    public SsoSessionStore() {
        this(null, null);
    }

    @Autowired
    public SsoSessionStore(SsoSessionRepository sessionRepository,
                           SsoSessionEventRepository eventRepository) {
        this.sessionRepository = sessionRepository;
        this.eventRepository = eventRepository;
    }

    public String issue(String subject, Role role, long ttlSeconds) {
        return issue(subject, role, ttlSeconds, "UNKNOWN", null, null);
    }

    @Transactional
    public String issue(String subject, Role role, long ttlSeconds,
                        String protocol, String issuer, UUID tenantId) {
        byte[] buf = new byte[24];
        random.nextBytes(buf);
        String token = "sso_" + Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
        Instant now = Instant.now();
        Instant expires = now.plusSeconds(Math.max(60, ttlSeconds));
        UUID id = UUID.randomUUID();
        String proto = protocol == null || protocol.isBlank() ? "UNKNOWN" : protocol.trim().toUpperCase();
        Role r = role == null ? Role.ANALYST : role;

        sessions.put(token, new Session(subject, r, expires, id, proto, issuer));

        if (sessionRepository != null) {
            SsoSessionEntity e = new SsoSessionEntity();
            e.setId(id);
            e.setTenantId(tenantId);
            e.setTokenSha256(sha256(token));
            e.setSubject(subject == null ? "unknown" : subject);
            e.setRole(r.name());
            e.setProtocol(proto);
            e.setIssuer(issuer);
            e.setIssuedAt(now);
            e.setExpiresAt(expires);
            e.setSeed(false);
            e.setCreatedAt(now);
            sessionRepository.save(e);
            recordEvent(tenantId, id, "ISSUED", subject, proto, "ttlSeconds=" + ttlSeconds, subject);
        }
        return token;
    }

    public Optional<Session> resolve(String token) {
        if (token == null || token.isBlank()) return Optional.empty();
        Session s = sessions.get(token);
        if (s != null) {
            if (!s.valid()) {
                sessions.remove(token);
                return Optional.empty();
            }
            if (sessionRepository != null && s.id() != null) {
                Optional<SsoSessionEntity> db = sessionRepository.findById(s.id());
                if (db.isPresent() && db.get().getRevokedAt() != null) {
                    sessions.remove(token);
                    return Optional.empty();
                }
            }
            return Optional.of(s);
        }
        if (sessionRepository == null) return Optional.empty();
        Optional<SsoSessionEntity> db = sessionRepository.findByTokenSha256(sha256(token));
        if (db.isEmpty()) return Optional.empty();
        SsoSessionEntity e = db.get();
        if (!e.isActive()) {
            sessions.remove(token);
            return Optional.empty();
        }
        Role role;
        try {
            role = Role.valueOf(e.getRole());
        } catch (Exception ex) {
            role = Role.ANALYST;
        }
        Session hydrated = new Session(e.getSubject(), role, e.getExpiresAt(),
                e.getId(), e.getProtocol(), e.getIssuer());
        sessions.put(token, hydrated);
        return Optional.of(hydrated);
    }

    @Transactional
    public Optional<SsoSessionEntity> revokeByToken(String token, String reason, String actor) {
        if (token == null || token.isBlank()) return Optional.empty();
        sessions.remove(token);
        if (sessionRepository == null) return Optional.empty();
        Optional<SsoSessionEntity> opt = sessionRepository.findByTokenSha256(sha256(token));
        if (opt.isEmpty()) return Optional.empty();
        return Optional.of(markRevoked(opt.get(), reason, actor));
    }

    @Transactional
    public Optional<SsoSessionEntity> revokeById(UUID id, String reason, String actor) {
        if (sessionRepository == null) return Optional.empty();
        Optional<SsoSessionEntity> opt = sessionRepository.findById(id);
        if (opt.isEmpty()) return Optional.empty();
        SsoSessionEntity e = opt.get();
        sessions.entrySet().removeIf(en -> e.getId().equals(en.getValue().id()));
        return Optional.of(markRevoked(e, reason, actor));
    }

    public Optional<SsoSessionEntity> findByToken(String token) {
        if (token == null || token.isBlank() || sessionRepository == null) return Optional.empty();
        return sessionRepository.findByTokenSha256(sha256(token));
    }

    public static String fingerprint(String tokenSha256) {
        if (tokenSha256 == null || tokenSha256.length() < 12) return "****";
        return tokenSha256.substring(0, 8) + "…" + tokenSha256.substring(tokenSha256.length() - 4);
    }

    public static String sha256(String token) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private SsoSessionEntity markRevoked(SsoSessionEntity e, String reason, String actor) {
        if (e.getRevokedAt() == null) {
            e.setRevokedAt(Instant.now());
            e.setRevokeReason(reason == null || reason.isBlank() ? "revoked" : reason.trim());
            e.setRevokeActor(actor);
            sessionRepository.save(e);
            recordEvent(e.getTenantId(), e.getId(), "REVOKED", e.getSubject(), e.getProtocol(),
                    e.getRevokeReason(), actor);
        }
        return e;
    }

    private void recordEvent(UUID tenantId, UUID sessionId, String type, String subject,
                             String protocol, String detail, String actor) {
        if (eventRepository == null) return;
        SsoSessionEventEntity ev = new SsoSessionEventEntity();
        ev.setId(UUID.randomUUID());
        ev.setTenantId(tenantId);
        ev.setSessionId(sessionId);
        ev.setEventType(type);
        ev.setSubject(subject);
        ev.setProtocol(protocol);
        ev.setDetail(detail);
        ev.setActor(actor);
        ev.setCreatedAt(Instant.now());
        eventRepository.save(ev);
    }
}
