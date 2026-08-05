package com.vulnscan.engine.tenant;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.TenantDataKeyEntity;
import com.vulnscan.core.repository.TenantDataKeyRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.audit.AuditService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 197 — per-tenant crypto envelope lite.
 * A master KEK wraps one AES-256-GCM data key per tenant; export payloads are sealed with the
 * tenant's data key and the tenant id as additional authenticated data, so a blob sealed for
 * tenant A cannot be opened under tenant B.
 * Not encrypted multi-tenant SaaS isolation product / not eIDAS / not an HSM-backed KMS.
 */
@Service
public class TenantCryptoEnvelopeService {

    public static final String CUE =
            "Per-tenant crypto envelope lite — not encrypted multi-tenant SaaS isolation product / not eIDAS";

    public static final String ALG = "AES-256-GCM";
    public static final int WAVE = 197;

    private static final Logger log = LoggerFactory.getLogger(TenantCryptoEnvelopeService.class);

    private static final String ENV_KEK = "VULNSCAN_TENANT_KEK";
    private static final String TRANSFORM = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final int IV_BYTES = 12;
    private static final int DEK_BYTES = 32;

    private final TenantDataKeyRepository keyRepository;
    private final AuditService auditService;
    private final SecureRandom random = new SecureRandom();
    private final ObjectMapper mapper = new ObjectMapper();

    private final byte[] masterKek;
    private final String kekFingerprint;
    private final boolean kekConfigured;

    public TenantCryptoEnvelopeService(TenantDataKeyRepository keyRepository,
                                       AuditService auditService,
                                       @Value("${vulnscan.tenant.kek:}") String configuredKek) {
        this.keyRepository = keyRepository;
        this.auditService = auditService;

        String raw = firstNonBlank(System.getenv(ENV_KEK), configuredKek);
        if (raw.isBlank()) {
            this.masterKek = derivedDevKek();
            this.kekConfigured = false;
            log.warn("No {} / vulnscan.tenant.kek configured — deriving a deterministic development KEK. "
                    + "Set a Base64 32-byte KEK before storing real customer evidence.", ENV_KEK);
        } else {
            this.masterKek = decodeKek(raw);
            this.kekConfigured = true;
        }
        this.kekFingerprint = sha256Hex(this.masterKek).substring(0, 16);
    }

    // --- key management ---

    @Transactional
    public TenantDataKeyEntity ensureKey(UUID tenantId) {
        UUID partition = TenantScope.normalize(tenantId);
        return keyRepository.findByTenantId(partition).orElseGet(() -> createKey(partition));
    }

    private TenantDataKeyEntity createKey(UUID partition) {
        byte[] dek = new byte[DEK_BYTES];
        random.nextBytes(dek);
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);

        byte[] wrapped = gcm(Cipher.ENCRYPT_MODE, masterKek, iv, aad(partition), dek);
        String keyId = "tdk-" + sha256Hex(dek).substring(0, 12);

        TenantDataKeyEntity row = new TenantDataKeyEntity();
        row.setId(UUID.randomUUID());
        row.setTenantId(partition);
        row.setKeyId(keyId);
        row.setWrappedDek(b64(wrapped));
        row.setWrapIv(b64(iv));
        row.setKekFingerprint(kekFingerprint);
        row.setStatus("ACTIVE");
        row.setCreatedAt(Instant.now());
        TenantDataKeyEntity saved = keyRepository.save(row);
        auditService.record("TENANT_DEK_CREATE", "system", "TenantDataKey", keyId,
                "alg=" + ALG + " kek=" + kekFingerprint, partition);
        return saved;
    }

    private byte[] unwrapDek(TenantDataKeyEntity row) {
        if (!kekFingerprint.equals(row.getKekFingerprint())) {
            throw new SecurityException("Tenant data key was wrapped under a different KEK ("
                    + row.getKekFingerprint() + ") — rotate or restore the original " + ENV_KEK);
        }
        return gcm(Cipher.DECRYPT_MODE, masterKek, unb64(row.getWrapIv()),
                aad(row.getTenantId()), unb64(row.getWrappedDek()));
    }

    // --- envelope ---

    /** Seal bytes for {@code tenantId}. The tenant id is bound into the AEAD tag. */
    @Transactional
    public Map<String, Object> encrypt(UUID tenantId, byte[] plaintext) {
        UUID partition = TenantScope.normalize(tenantId);
        TenantDataKeyEntity keyRow = ensureKey(partition);
        byte[] dek = unwrapDek(keyRow);
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        byte[] ciphertext = gcm(Cipher.ENCRYPT_MODE, dek, iv, aad(partition), plaintext);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("alg", ALG);
        out.put("keyId", keyRow.getKeyId());
        out.put("tenantId", partition.toString());
        out.put("ivB64", b64(iv));
        out.put("ciphertextB64", b64(ciphertext));
        out.put("plaintextSha256", sha256Hex(plaintext));
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> encryptJson(UUID tenantId, Object payload) {
        return encrypt(tenantId, toJson(payload).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Open a blob previously sealed for {@code tenantId}. Presenting another tenant's blob fails:
     * the data key differs and the tenant id is authenticated, so GCM rejects the tag.
     */
    @Transactional
    public byte[] decrypt(UUID tenantId, Map<String, Object> blob) {
        if (blob == null) {
            throw new IllegalArgumentException("envelope blob required");
        }
        String ciphertextB64 = str(blob.get("ciphertextB64"));
        String ivB64 = str(blob.get("ivB64"));
        if (ciphertextB64 == null || ivB64 == null) {
            throw new IllegalArgumentException("ciphertextB64 and ivB64 required");
        }
        UUID partition = TenantScope.normalize(tenantId);
        String presentedKeyId = str(blob.get("keyId"));
        // Prefer keyId ownership check so a foreign keyId denies with "does not belong"
        // even when the caller has not yet provisioned their own data key.
        if (presentedKeyId != null) {
            TenantDataKeyEntity byKeyId = keyRepository.findByKeyId(presentedKeyId).orElse(null);
            if (byKeyId != null && !partition.equals(byKeyId.getTenantId())) {
                throw new SecurityException("Envelope keyId " + presentedKeyId
                        + " does not belong to tenant " + partition);
            }
        }
        TenantDataKeyEntity keyRow = keyRepository.findByTenantId(partition)
                .orElseThrow(() -> new SecurityException(
                        "No data key for tenant " + partition + " — envelope cannot be opened"));
        if (presentedKeyId != null && !presentedKeyId.equals(keyRow.getKeyId())) {
            throw new SecurityException("Envelope keyId " + presentedKeyId
                    + " does not belong to tenant " + partition);
        }

        byte[] dek = unwrapDek(keyRow);
        try {
            return gcm(Cipher.DECRYPT_MODE, dek, unb64(ivB64), aad(partition), unb64(ciphertextB64));
        } catch (SecurityException e) {
            throw new SecurityException("Envelope decrypt failed for tenant " + partition
                    + " — wrong tenant key or tampered ciphertext");
        }
    }

    public String decryptToString(UUID tenantId, Map<String, Object> blob) {
        return new String(decrypt(tenantId, blob), StandardCharsets.UTF_8);
    }

    /** Wrap an export payload in an envelope, dropping the plaintext from the response. */
    @Transactional
    public Map<String, Object> sealExport(UUID tenantId, String exportFormat, Object payload) {
        Map<String, Object> envelope = encryptJson(tenantId, payload);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "SEALED");
        out.put("exportFormat", exportFormat);
        out.put("envelope", envelope);
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    // --- reporting ---

    @Transactional(readOnly = true)
    public Map<String, Object> status(UUID tenantId) {
        UUID partition = TenantScope.normalize(tenantId);
        TenantDataKeyEntity row = keyRepository.findByTenantId(partition).orElse(null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tenantId", partition.toString());
        out.put("alg", ALG);
        out.put("kekConfigured", kekConfigured);
        out.put("kekFingerprint", kekFingerprint);
        out.put("kekSource", kekConfigured ? ENV_KEK + " / vulnscan.tenant.kek" : "derived-dev-default");
        out.put("keyPresent", row != null);
        out.put("keyId", row == null ? null : row.getKeyId());
        out.put("createdAt", row == null || row.getCreatedAt() == null ? null : row.getCreatedAt().toString());
        out.put("tenantKeysTotal", keyRepository.count());
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listKeys() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (TenantDataKeyEntity k : keyRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("keyId", k.getKeyId());
            m.put("tenantId", k.getTenantId().toString());
            m.put("kekFingerprint", k.getKekFingerprint());
            m.put("status", k.getStatus());
            m.put("createdAt", k.getCreatedAt() == null ? null : k.getCreatedAt().toString());
            items.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    // --- crypto primitives ---

    private static byte[] gcm(int mode, byte[] key, byte[] iv, byte[] aad, byte[] input) {
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORM);
            SecretKey secret = new SecretKeySpec(key, "AES");
            cipher.init(mode, secret, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            return cipher.doFinal(input);
        } catch (javax.crypto.AEADBadTagException e) {
            throw new SecurityException("AES-GCM authentication tag mismatch");
        } catch (Exception e) {
            throw new IllegalStateException("AES-GCM " + (mode == Cipher.ENCRYPT_MODE ? "encrypt" : "decrypt")
                    + " failed: " + e.getMessage(), e);
        }
    }

    private static byte[] aad(UUID tenantId) {
        return ("vulnscan-tenant:" + tenantId).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] decodeKek(String raw) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(raw.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(ENV_KEK + " must be Base64-encoded 32 bytes");
        }
        if (decoded.length != 32) {
            throw new IllegalStateException(ENV_KEK + " must decode to exactly 32 bytes (got "
                    + decoded.length + ")");
        }
        return decoded;
    }

    private static byte[] derivedDevKek() {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest("vulnscan-dev-tenant-kek".getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String sha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private String toJson(Object payload) {
        try {
            return mapper.writeValueAsString(payload);
        } catch (Exception e) {
            throw new IllegalStateException("JSON serialize failed", e);
        }
    }

    private static String b64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    private static byte[] unb64(String value) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("invalid Base64 in envelope");
        }
    }

    private static String str(Object v) {
        return v == null || String.valueOf(v).isBlank() ? null : String.valueOf(v);
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) return v.trim();
        }
        return "";
    }
}
