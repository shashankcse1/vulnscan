package com.vulnscan.server.security;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.SsoSessionEntity;
import com.vulnscan.core.entity.SsoSessionEventEntity;
import com.vulnscan.core.repository.SsoSessionEventRepository;
import com.vulnscan.core.repository.SsoSessionRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 93 — IdP session control-plane lite (inventory / revoke / audit).
 * Not a full OIDC IdP / user directory / federation broker.
 */
@Service
public class SsoSessionControlService {

    private final SsoSessionRepository sessionRepository;
    private final SsoSessionEventRepository eventRepository;
    private final SsoSessionStore sessionStore;
    private final AuditService auditService;
    private final SecureRandom random = new SecureRandom();

    public SsoSessionControlService(SsoSessionRepository sessionRepository,
                                    SsoSessionEventRepository eventRepository,
                                    SsoSessionStore sessionStore,
                                    AuditService auditService) {
        this.sessionRepository = sessionRepository;
        this.eventRepository = eventRepository;
        this.sessionStore = sessionStore;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> current(String bearerToken) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (bearerToken == null || !bearerToken.startsWith("sso_")) {
            out.put("authenticated", false);
            out.put("ssoSession", false);
            out.put("cue", "No sso_* Bearer presented — API key / JWT path");
            return out;
        }
        var mem = sessionStore.resolve(bearerToken);
        var db = sessionStore.findByToken(bearerToken);
        if (mem.isEmpty() && db.isEmpty()) {
            out.put("authenticated", false);
            out.put("ssoSession", true);
            out.put("cue", "SSO session missing or expired");
            return out;
        }
        out.put("authenticated", true);
        out.put("ssoSession", true);
        if (mem.isPresent()) {
            var s = mem.get();
            out.put("sessionId", s.id() == null ? null : s.id().toString());
            out.put("subject", s.subject());
            out.put("role", s.role().name());
            out.put("protocol", s.protocol());
            out.put("issuer", s.issuer());
            out.put("expiresAt", s.expiresAt().toString());
        }
        db.ifPresent(e -> {
            out.putIfAbsent("sessionId", e.getId().toString());
            out.put("issuedAt", e.getIssuedAt() == null ? null : e.getIssuedAt().toString());
            out.put("fingerprint", SsoSessionStore.fingerprint(e.getTokenSha256()));
            out.put("revoked", e.getRevokedAt() != null);
            out.putIfAbsent("protocol", e.getProtocol());
            out.putIfAbsent("issuer", e.getIssuer());
        });
        out.put("cue", "Current SSO session (Wave 93) — relying-party session, not IdP");
        return out;
    }

    @Transactional
    public Map<String, Object> logout(String bearerToken, String actor) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (bearerToken == null || !bearerToken.startsWith("sso_")) {
            out.put("revoked", false);
            out.put("cue", "Logout requires sso_* Bearer");
            return out;
        }
        var revoked = sessionStore.revokeByToken(bearerToken, "logout", actor);
        out.put("revoked", revoked.isPresent());
        if (revoked.isPresent()) {
            out.put("sessionId", revoked.get().getId().toString());
            out.put("subject", revoked.get().getSubject());
        }
        out.put("cue", revoked.isPresent()
                ? "SSO session revoked (logout)"
                : "No matching SSO session to revoke");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, Boolean activeOnly, String protocol, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String proto = protocol == null || protocol.isBlank() ? null : protocol.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SsoSessionEntity e : rowsFor(tenantId)) {
            if (activeOnly != null && activeOnly && !e.isActive()) continue;
            if (activeOnly != null && !activeOnly && e.isActive()) continue;
            if (proto != null && !proto.equalsIgnoreCase(e.getProtocol())) continue;
            items.add(view(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "SSO session inventory — fingerprint only, never raw token (Wave 93)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SsoSessionEntity> rows = rowsFor(tenantId);
        int active = 0;
        int revoked = 0;
        int expired = 0;
        int oidc = 0;
        int saml = 0;
        Map<String, Integer> byRole = new LinkedHashMap<>();
        Instant now = Instant.now();
        for (SsoSessionEntity e : rows) {
            if (e.getRevokedAt() != null) revoked++;
            else if (e.getExpiresAt() != null && !now.isBefore(e.getExpiresAt())) expired++;
            else active++;
            if ("OIDC".equalsIgnoreCase(e.getProtocol())) oidc++;
            if ("SAML".equalsIgnoreCase(e.getProtocol())) saml++;
            byRole.merge(e.getRole(), 1, Integer::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", rows.size());
        out.put("active", active);
        out.put("revoked", revoked);
        out.put("expired", expired);
        out.put("oidc", oidc);
        out.put("saml", saml);
        out.put("byRole", byRole);
        out.put("seedRows", sessionRepository.countBySeedTrue());
        out.put("events", eventRepository.count());
        out.put("cue", "SSO session control-plane summary (Wave 93) — not a full IdP product");
        return out;
    }

    @Transactional
    public Map<String, Object> revoke(UUID id, Map<String, Object> body, String actor) {
        String reason = body == null || body.get("reason") == null
                ? null : String.valueOf(body.get("reason")).trim();
        if (reason == null || reason.isBlank()) {
            throw new IllegalArgumentException("reason is required");
        }
        var revoked = sessionStore.revokeById(id, reason, actor);
        if (revoked.isEmpty()) throw new IllegalArgumentException("Session not found");
        auditService.record("SSO_SESSION_REVOKED", actor, "SsoSession", id.toString(), reason, null);
        Map<String, Object> out = view(revoked.get());
        out.put("cue", "SSO session revoked by admin");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        if (!forceSeed) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("mode", "noop");
            out.put("upserted", 0);
            out.put("cue", "Set forceSeed:true to seed lab SSO session inventory (offline)");
            return out;
        }
        List<Map<String, Object>> seeds = List.of(
                seedSpec("alice@example.com", "ANALYST", "OIDC", "http://localhost:8081/realms/vulnscan", false),
                seedSpec("bob@example.com", "VIEWER", "SAML", "urn:example:idp", false),
                seedSpec("carol@example.com", "ADMIN", "OIDC", "http://localhost:8081/realms/vulnscan", true)
        );
        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> s : seeds) {
                upserted.add(view(persistSeed(tenantId, s, actor)));
            }
            auditService.record("SSO_SESSION_SEED", actor, "SsoSession", null,
                    "upserted=" + upserted.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", "forceSeed-lab");
        out.put("checked", seeds.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? seeds : upserted);
        out.put("cue", dryRun
                ? "SSO session seed dry-run — set dryRun:false"
                : "Lab SSO sessions seeded (fingerprints only; not live IdP)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> events(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<SsoSessionEventEntity> rows = tenantId == null
                ? eventRepository.findAllByOrderByCreatedAtDesc()
                : eventRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (rows.isEmpty()) rows = eventRepository.findAllByOrderByCreatedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        for (SsoSessionEventEntity e : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", e.getId().toString());
            m.put("sessionId", e.getSessionId() == null ? null : e.getSessionId().toString());
            m.put("eventType", e.getEventType());
            m.put("subject", e.getSubject());
            m.put("protocol", e.getProtocol());
            m.put("detail", e.getDetail());
            m.put("actor", e.getActor());
            m.put("at", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
            items.add(m);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "SSO session audit events (Wave 93)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int limit) {
        int lim = Math.max(1, Math.min(limit, 500));
        StringBuilder csv = new StringBuilder(
                "subject,role,protocol,active,fingerprint,issuedAt,expiresAt,revokedAt\n");
        List<Map<String, Object>> items = new ArrayList<>();
        int n = 0;
        for (SsoSessionEntity e : rowsFor(tenantId)) {
            items.add(view(e));
            csv.append(csvEsc(e.getSubject())).append(',')
                    .append(csvEsc(e.getRole())).append(',')
                    .append(csvEsc(e.getProtocol())).append(',')
                    .append(e.isActive()).append(',')
                    .append(csvEsc(SsoSessionStore.fingerprint(e.getTokenSha256()))).append(',')
                    .append(csvEsc(e.getIssuedAt() == null ? null : e.getIssuedAt().toString())).append(',')
                    .append(csvEsc(e.getExpiresAt() == null ? null : e.getExpiresAt().toString())).append(',')
                    .append(csvEsc(e.getRevokedAt() == null ? null : e.getRevokedAt().toString())).append('\n');
            if (++n >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        String fmt = format == null ? "json" : format.toLowerCase(Locale.ROOT);
        out.put("format", fmt);
        out.put("count", items.size());
        if ("csv".equals(fmt)) out.put("csv", csv.toString());
        else out.put("items", items);
        out.put("cue", "SSO session export — redacted fingerprints only (Wave 93)");
        return out;
    }

    /** Lab helper: issue a real in-memory+DB session (used by ApiTest). */
    @Transactional
    public String issueLab(String subject, Role role, String protocol) {
        return sessionStore.issue(subject, role, 3600, protocol, "lab://wave93", null);
    }

    private SsoSessionEntity persistSeed(UUID tenantId, Map<String, Object> s, String actor) {
        byte[] buf = new byte[32];
        random.nextBytes(buf);
        String fakeTokenMaterial = "seed_" + HexFormat.of().formatHex(buf);
        Instant now = Instant.now();
        boolean revoked = Boolean.TRUE.equals(s.get("revoked"));
        SsoSessionEntity e = new SsoSessionEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setTokenSha256(sha256(fakeTokenMaterial));
        e.setSubject(String.valueOf(s.get("subject")));
        e.setRole(String.valueOf(s.get("role")));
        e.setProtocol(String.valueOf(s.get("protocol")));
        e.setIssuer(s.get("issuer") == null ? null : String.valueOf(s.get("issuer")));
        e.setIssuedAt(now.minusSeconds(3600));
        e.setExpiresAt(now.plusSeconds(8 * 3600));
        e.setSeed(true);
        e.setCreatedAt(now);
        if (revoked) {
            e.setRevokedAt(now.minusSeconds(600));
            e.setRevokeReason("seed-revoked");
            e.setRevokeActor(actor);
        }
        sessionRepository.save(e);

        SsoSessionEventEntity ev = new SsoSessionEventEntity();
        ev.setId(UUID.randomUUID());
        ev.setTenantId(tenantId);
        ev.setSessionId(e.getId());
        ev.setEventType(revoked ? "REVOKED" : "ISSUED");
        ev.setSubject(e.getSubject());
        ev.setProtocol(e.getProtocol());
        ev.setDetail("forceSeed lab");
        ev.setActor(actor);
        ev.setCreatedAt(now);
        eventRepository.save(ev);
        return e;
    }

    private static Map<String, Object> seedSpec(String subject, String role, String protocol,
                                                String issuer, boolean revoked) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("subject", subject);
        m.put("role", role);
        m.put("protocol", protocol);
        m.put("issuer", issuer);
        m.put("revoked", revoked);
        return m;
    }

    private List<SsoSessionEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return sessionRepository.findAllByOrderByIssuedAtDesc();
        List<SsoSessionEntity> t = sessionRepository.findByTenantIdOrderByIssuedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return sessionRepository.findAllByOrderByIssuedAtDesc();
    }

    private Map<String, Object> view(SsoSessionEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("subject", e.getSubject());
        m.put("role", e.getRole());
        m.put("protocol", e.getProtocol());
        m.put("issuer", e.getIssuer());
        m.put("fingerprint", SsoSessionStore.fingerprint(e.getTokenSha256()));
        m.put("active", e.isActive());
        m.put("seed", e.isSeed());
        m.put("issuedAt", e.getIssuedAt() == null ? null : e.getIssuedAt().toString());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        m.put("revokedAt", e.getRevokedAt() == null ? null : e.getRevokedAt().toString());
        m.put("revokeReason", e.getRevokeReason());
        // never expose tokenSha256 raw in list views beyond fingerprint
        return m;
    }

    private static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String csvEsc(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
