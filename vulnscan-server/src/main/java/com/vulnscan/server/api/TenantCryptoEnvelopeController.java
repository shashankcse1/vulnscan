package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.engine.tenant.TenantCryptoEnvelopeService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Wave 197 — per-tenant crypto envelope.
 * Not encrypted multi-tenant SaaS isolation product / not eIDAS.
 */
@RestController
@RequestMapping("/api/v1/tenant/crypto")
public class TenantCryptoEnvelopeController {

    private final TenantCryptoEnvelopeService service;

    public TenantCryptoEnvelopeController(TenantCryptoEnvelopeService service) {
        this.service = service;
    }

    @GetMapping("/status")
    public Map<String, Object> status() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return wrap(service.status(AuthContext.tenantId()));
    }

    @GetMapping("/keys")
    public Map<String, Object> keys() {
        AuthContext.requireAtLeast(Role.ADMIN);
        return wrap(service.listKeys());
    }

    @PostMapping("/keys/ensure")
    public Map<String, Object> ensureKey() {
        AuthContext.requireAtLeast(Role.ANALYST);
        service.ensureKey(AuthContext.tenantId());
        return wrap(service.status(AuthContext.tenantId()));
    }

    /** Seal {@code plaintext} (UTF-8) or {@code plaintextB64} for the calling tenant. */
    @PostMapping("/encrypt")
    public Map<String, Object> encrypt(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        byte[] plaintext = readPlaintext(body);
        return wrap(service.encrypt(AuthContext.tenantId(), plaintext));
    }

    /** Open an envelope. Another tenant's blob is rejected with 403 by AES-GCM authentication. */
    @PostMapping("/decrypt")
    public Map<String, Object> decrypt(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        Map<String, Object> blob = blobOf(body);
        byte[] plaintext;
        try {
            plaintext = service.decrypt(AuthContext.tenantId(), blob);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    e.getMessage() == null ? "bad request" : e.getMessage());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("decrypted", true);
        out.put("plaintext", new String(plaintext, StandardCharsets.UTF_8));
        out.put("plaintextB64", Base64.getEncoder().encodeToString(plaintext));
        out.put("wave", 197);
        out.put("cue", TenantCryptoEnvelopeService.CUE);
        return wrap(out);
    }

    private static byte[] readPlaintext(Map<String, Object> body) {
        if (body == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "plaintext required");
        }
        Object b64 = body.get("plaintextB64");
        if (b64 != null && !String.valueOf(b64).isBlank()) {
            try {
                return Base64.getDecoder().decode(String.valueOf(b64).trim());
            } catch (IllegalArgumentException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "plaintextB64 must be Base64");
            }
        }
        Object raw = body.get("plaintext");
        if (raw == null || String.valueOf(raw).isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "plaintext or plaintextB64 required");
        }
        return String.valueOf(raw).getBytes(StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> blobOf(Map<String, Object> body) {
        if (body == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "envelope required");
        }
        if (body.get("envelope") instanceof Map<?, ?> nested) {
            return (Map<String, Object>) nested;
        }
        return body;
    }

    private static Map<String, Object> wrap(Map<String, Object> data) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantCrypto", data);
        return out;
    }
}
