package com.vulnscan.engine.security;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.ApiTokenEntity;
import com.vulnscan.core.repository.ApiTokenRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 30 — multi-token API key CRUD (hashed at rest). Env {@code VULNSCAN_API_KEY} remains the
 * bootstrap ops key; DB tokens are scoped by role / optional tenant.
 */
@Service
public class ApiTokenService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ApiTokenRepository repository;
    private final AuditService auditService;

    public ApiTokenService(ApiTokenRepository repository, AuditService auditService) {
        this.repository = repository;
        this.auditService = auditService;
    }

    public record ResolvedToken(UUID id, String subject, Role role, UUID tenantId) {}

    @Transactional
    public Map<String, Object> create(String name, String roleRaw, Instant expiresAt, UUID tenantId, String createdBy) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("name is required");
        }
        Role role = parseRole(roleRaw);
        String plaintext = "vs_" + randomHex(32);
        String prefix = plaintext.substring(0, 10);
        ApiTokenEntity e = new ApiTokenEntity();
        e.setId(UUID.randomUUID());
        e.setName(name.trim());
        e.setTokenPrefix(prefix);
        e.setTokenHash(sha256(plaintext));
        e.setRole(role.name());
        e.setTenantId(tenantId);
        e.setExpiresAt(expiresAt);
        e.setCreatedAt(Instant.now());
        e.setCreatedBy(createdBy == null ? "api" : createdBy);
        repository.save(e);
        auditService.record("API_TOKEN_CREATED", createdBy, "ApiToken", e.getId().toString(),
                e.getName() + " role=" + e.getRole(), tenantId);

        Map<String, Object> out = toMeta(e);
        out.put("token", plaintext);
        out.put("cue", "Copy the token now — it is shown only once (hashed at rest)");
        return out;
    }

    public List<Map<String, Object>> list(UUID tenantFilter) {
        List<ApiTokenEntity> rows = tenantFilter == null
                ? repository.findAllByOrderByCreatedAtDesc()
                : repository.findByTenantIdOrderByCreatedAtDesc(tenantFilter);
        return rows.stream().map(this::toMeta).toList();
    }

    @Transactional
    public Map<String, Object> revoke(UUID id, String actor) {
        ApiTokenEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Token not found"));
        if (e.getRevokedAt() == null) {
            e.setRevokedAt(Instant.now());
            repository.save(e);
            auditService.record("API_TOKEN_REVOKED", actor, "ApiToken", id.toString(), e.getName(),
                    e.getTenantId());
        }
        Map<String, Object> out = toMeta(e);
        out.put("revoked", true);
        return out;
    }

    @Transactional
    public Map<String, Object> rotate(UUID id, String actor) {
        ApiTokenEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Token not found"));
        if (e.getRevokedAt() != null) {
            throw new IllegalArgumentException("Token is revoked");
        }
        String plaintext = "vs_" + randomHex(32);
        e.setTokenPrefix(plaintext.substring(0, 10));
        e.setTokenHash(sha256(plaintext));
        e.setLastUsedAt(null);
        repository.save(e);
        auditService.record("API_TOKEN_ROTATED", actor, "ApiToken", id.toString(), e.getName(),
                e.getTenantId());
        Map<String, Object> out = toMeta(e);
        out.put("token", plaintext);
        out.put("cue", "Copy the rotated token now — previous secret is invalid");
        return out;
    }

    /**
     * Resolve a presented secret to an active token. Updates lastUsedAt opportunistically.
     */
    @Transactional
    public Optional<ResolvedToken> authenticate(String presented) {
        if (presented == null || presented.isBlank()) return Optional.empty();
        String hash = sha256(presented.trim());
        Optional<ApiTokenEntity> hit = repository.findByTokenHashAndRevokedAtIsNull(hash);
        if (hit.isEmpty()) return Optional.empty();
        ApiTokenEntity e = hit.get();
        if (e.getExpiresAt() != null && e.getExpiresAt().isBefore(Instant.now())) {
            return Optional.empty();
        }
        e.setLastUsedAt(Instant.now());
        repository.save(e);
        Role role = parseRole(e.getRole());
        String subject = "api-token:" + e.getTokenPrefix();
        return Optional.of(new ResolvedToken(e.getId(), subject, role, e.getTenantId()));
    }

    private Map<String, Object> toMeta(ApiTokenEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("prefix", e.getTokenPrefix());
        m.put("role", e.getRole());
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        m.put("lastUsedAt", e.getLastUsedAt() == null ? null : e.getLastUsedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        m.put("revoked", e.getRevokedAt() != null);
        m.put("revokedAt", e.getRevokedAt() == null ? null : e.getRevokedAt().toString());
        return m;
    }

    private static Role parseRole(String raw) {
        if (raw == null || raw.isBlank()) return Role.ANALYST;
        try {
            return Role.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            return Role.ANALYST;
        }
    }

    static String sha256(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(dig);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String randomHex(int bytes) {
        byte[] buf = new byte[bytes];
        RANDOM.nextBytes(buf);
        return HexFormat.of().formatHex(buf);
    }
}
