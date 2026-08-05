package com.vulnscan.engine.external;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.EuCounselPackService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 305 — sovereign dark-site offline pack (Trivy/Grype DB cues + EU counsel export).
 * Not accredited air-gap certification / not Harbor blob daemon.
 */
@Service
public class AirGapSovereignOfflinePackService {

    public static final String CUE =
            "Sovereign offline pack lite — Trivy/Grype catalog + EU counsel export; not accredited air-gap cert";

    private final ObjectProvider<AirGapCatalogApplianceService> applianceProvider;
    private final ObjectProvider<EuCounselPackService> counselProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> lastManifest = new ConcurrentHashMap<>();

    public AirGapSovereignOfflinePackService(ObjectProvider<AirGapCatalogApplianceService> applianceProvider,
                                             ObjectProvider<EuCounselPackService> counselProvider,
                                             AuditService auditService) {
        this.applianceProvider = applianceProvider;
        this.counselProvider = counselProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> plan(UUID tenantId) {
        List<Map<String, Object>> domains = new ArrayList<>();
        domains.add(domainCue("trivy-db", tenantId));
        domains.add(domainCue("grype", tenantId));
        domains.add(counselCue(tenantId));

        int ready = 0;
        for (Map<String, Object> d : domains) {
            if (Boolean.TRUE.equals(d.get("ready"))) ready++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domains", domains);
        out.put("readyCount", ready);
        out.put("domainCount", domains.size());
        out.put("steps", List.of("trivy-db-fresh", "grype-fresh", "eu-counsel-export"));
        out.put("wave", 305);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> build(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<String> wanted = List.of("trivy-db", "grype", "eu-counsel");
        if (body != null && body.get("domains") instanceof List<?> list && !list.isEmpty()) {
            List<String> custom = new ArrayList<>();
            for (Object o : list) custom.add(String.valueOf(o).trim().toLowerCase(Locale.ROOT));
            wanted = custom;
        }

        AirGapCatalogApplianceService appliance = applianceProvider.getIfAvailable();
        if (appliance != null && forceSeed && !dryRun) {
            appliance.syncBundle(Map.of("domains", List.of("trivy-db", "grype"), "forceSeed", true, "dryRun", false),
                    tenantId, actor);
        }

        List<Map<String, Object>> domainDigests = new ArrayList<>();
        for (String id : wanted) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", id);
            if ("eu-counsel".equals(id)) {
                EuCounselPackService counsel = counselProvider.getIfAvailable();
                Map<String, Object> export = counsel == null ? Map.of() : counsel.export(tenantId);
                String digest = sha256(String.valueOf(export));
                row.put("digest", digest);
                row.put("ready", counsel != null);
                row.put("articleCount", articleCountFromExport(export));
            } else {
                Map<String, Object> cue = domainCue(id, tenantId);
                row.putAll(cue);
                row.put("digest", sha256(id + ":" + cue.getOrDefault("summary", "")));
            }
            domainDigests.add(row);
        }

        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("format", "VULNSCAN_SOVEREIGN_OFFLINE_PACK");
        manifest.put("generatedAt", Instant.now().toString());
        manifest.put("domains", domainDigests);
        manifest.put("packDigest", sha256(String.valueOf(domainDigests)));
        manifest.put("wave", 305);
        manifest.put("cue", CUE);

        if (!dryRun) {
            lastManifest.put(tenantKey(tenantId), manifest);
            auditService.record("AIRGAP_SOVEREIGN_PACK_BUILD", actor, "AirGapSovereignPack", null,
                    "domains=" + wanted.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("manifest", manifest);
        out.put("domainCount", domainDigests.size());
        out.put("wave", 305);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> verify(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        Map<String, Object> stored = lastManifest.get(tenantKey(tenantId));
        Map<String, Object> provided = body != null && body.get("manifest") instanceof Map<?, ?> m
                ? castMap(m) : stored;

        boolean pass = provided != null && provided.get("packDigest") != null
                && provided.get("domains") instanceof List<?> list && !list.isEmpty();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("passed", pass);
        out.put("hasStoredManifest", stored != null);
        out.put("packDigest", provided == null ? null : provided.get("packDigest"));
        out.put("wave", 305);
        out.put("cue", pass
                ? "Sovereign pack verify lite — digests present; not accredited chain-of-custody"
                : "No pack manifest — POST /build first");
        if (!dryRun) {
            auditService.record("AIRGAP_SOVEREIGN_PACK_VERIFY", actor, "AirGapSovereignPack", null,
                    "passed=" + pass, tenantId);
        }
        return out;
    }

    private Map<String, Object> domainCue(String id, UUID tenantId) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        AirGapCatalogApplianceService appliance = applianceProvider.getIfAvailable();
        if (appliance == null) {
            row.put("ready", false);
            row.put("cue", "AirGapCatalogApplianceService unavailable");
            return row;
        }
        Map<String, Object> freshness = appliance.freshness(tenantId);
        boolean ready = false;
        if (freshness.get("domains") instanceof List<?> list) {
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> d)) continue;
                if (id.equals(String.valueOf(d.get("id")))) {
                    ready = Boolean.TRUE.equals(d.get("ready"))
                            || "GREEN".equals(String.valueOf(d.get("status")))
                            || intVal(d.get("count")) > 0
                            || d.get("lastSync") != null;
                    row.put("summary", d);
                    break;
                }
            }
        }
        // Lab soft-ready: domain declared in appliance even if empty
        Map<String, Object> manifest = appliance.manifest(tenantId);
        if (!ready && manifest.get("domains") instanceof List<?> list) {
            for (Object o : list) {
                if (o instanceof Map<?, ?> d && id.equals(String.valueOf(d.get("id")))) {
                    ready = true;
                    row.put("declared", true);
                    break;
                }
            }
        }
        row.put("ready", ready);
        return row;
    }

    private Map<String, Object> counselCue(UUID tenantId) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", "eu-counsel");
        EuCounselPackService counsel = counselProvider.getIfAvailable();
        if (counsel == null) {
            row.put("ready", false);
            return row;
        }
        Map<String, Object> pack = counsel.pack(tenantId);
        row.put("ready", true);
        row.put("articleCount", pack.get("articleCount"));
        row.put("version", pack.get("version"));
        return row;
    }

    private static int articleCountFromExport(Map<String, Object> export) {
        Object exp = export.get("export");
        if (!(exp instanceof Map<?, ?> m)) return 0;
        Object articles = m.get("articles");
        if (articles instanceof List<?> l) return l.size();
        return 0;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Map<?, ?> m) {
        return (Map<String, Object>) m;
    }

    private static String tenantKey(UUID tenantId) {
        return tenantId == null ? "_global" : tenantId.toString();
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        return 0;
    }

    private static String sha256(String s) {
        try {
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(dig);
        } catch (Exception e) {
            return "hash-error";
        }
    }
}
