package com.vulnscan.engine.supplychain;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.CosignSyftEvaluateService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 368 — Attestation store lab deepen (Cosign/Syft/SLSA cues).
 * Unified lab envelope over verifier + seeded attestations — not Rekor transparency log SaaS.
 */
@Service
public class AttestationStoreLabService {

    public static final String CUE =
            "Attestation store lab lite — Cosign/Syft/SLSA cue inventory; not Rekor/Fulcio SaaS";

    private final ObjectProvider<SlsaVerifierService> verifierProvider;
    private final ObjectProvider<CosignSyftEvaluateService> cosignSyftProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> store = new ConcurrentHashMap<>();

    public AttestationStoreLabService(ObjectProvider<SlsaVerifierService> verifierProvider,
                                      ObjectProvider<CosignSyftEvaluateService> cosignSyftProvider,
                                      AuditService auditService) {
        this.verifierProvider = verifierProvider;
        this.cosignSyftProvider = cosignSyftProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> items = new ArrayList<>();
        SlsaVerifierService verifier = verifierProvider.getIfAvailable();
        if (verifier != null) {
            try {
                Map<String, Object> summary = verifier.summary(25);
                Object list = summary.get("items");
                if (list instanceof List<?> l) {
                    for (Object o : l) {
                        if (!(o instanceof Map<?, ?> m)) continue;
                        Map<String, Object> row = new LinkedHashMap<>();
                        Object id = m.get("id") != null ? m.get("id") : m.get("digest");
                        Object subject = m.get("subject") != null ? m.get("subject") : m.get("digest");
                        Object status = m.get("verified") != null ? m.get("verified") : m.get("passed");
                        row.put("id", String.valueOf(id));
                        row.put("type", "SLSA");
                        row.put("subject", subject);
                        row.put("status", status);
                        row.put("source", "VERIFIER");
                        row.put("updatedAt", Instant.now().toString());
                        items.add(row);
                    }
                }
            } catch (Exception ignored) {
            }
        }
        CosignSyftEvaluateService cs = cosignSyftProvider.getIfAvailable();
        if (cs != null && forceSeed) {
            try {
                Map<String, Object> cosign = cs.evaluateCosign(Map.of("forceSeed", true, "dryRun", true), tenantId, actor);
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", "cosign-eval");
                row.put("type", "COSIGN");
                row.put("subject", "portfolio");
                row.put("status", cosign.getOrDefault("passed", cosign.get("wave")));
                row.put("source", "COSIGN_EVAL");
                row.put("preview", Map.of("wave", cosign.get("wave"), "cue", cosign.get("cue")));
                row.put("updatedAt", Instant.now().toString());
                items.add(row);
            } catch (Exception ignored) {
            }
        }
        if (forceSeed && items.isEmpty()) {
            items.addAll(seed());
        }
        if (!dryRun) {
            for (Map<String, Object> row : items) {
                store.put(String.valueOf(row.get("id")), row);
            }
            auditService.record("ATTESTATION_STORE_SYNC", actor, "AttestationStore", "sync",
                    "items=" + items.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", items.size());
        out.put("items", dryRun ? items : new ArrayList<>(store.values()));
        out.put("wave", 368);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art20"));
        return out;
    }

    public Map<String, Object> inventory(Map<String, Object> body, UUID tenantId) {
        if (store.isEmpty()) {
            for (Map<String, Object> s : seed()) store.putIfAbsent(String.valueOf(s.get("id")), s);
        }
        String type = body == null || body.get("type") == null ? null
                : String.valueOf(body.get("type")).trim().toUpperCase();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, Long> byType = new LinkedHashMap<>();
        for (Map<String, Object> s : store.values()) {
            String t = String.valueOf(s.getOrDefault("type", "UNKNOWN"));
            byType.merge(t, 1L, Long::sum);
            if (type != null && !type.equals(t)) continue;
            items.add(s);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("byType", byType);
        out.put("items", items);
        out.put("wave", 368);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(att("att-slsa-1", "SLSA", "sha256:aaa111", true));
        list.add(att("att-cosign-1", "COSIGN", "ghcr.io/example/api:1.2.0", true));
        list.add(att("att-syft-1", "SYFT", "pkg:maven/com.example/api@1.2.0", true));
        list.add(att("att-slsa-2", "SLSA", "sha256:ccc333", false));
        return list;
    }

    private static Map<String, Object> att(String id, String type, String subject, boolean ok) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("type", type);
        m.put("subject", subject);
        m.put("status", ok);
        m.put("source", "SEED");
        m.put("updatedAt", Instant.now().toString());
        return m;
    }
}
