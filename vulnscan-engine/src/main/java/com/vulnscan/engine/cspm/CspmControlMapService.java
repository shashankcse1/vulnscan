package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 386 — CSPM control → CIS/NIST/NIS2 map pack lite.
 * Seeded crosswalk cues — not GRC SaaS / not notified-body certification.
 */
@Service
public class CspmControlMapService {

    public static final String CUE =
            "CSPM control map lite — CIS/NIST/NIS2 crosswalk cues; not GRC SaaS / not notified-body";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> mappings = new ConcurrentHashMap<>();

    public CspmControlMapService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> seeded = forceSeed ? seed() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> m : seeded) mappings.put(String.valueOf(m.get("id")), m);
            auditService.record("CSPM_CONTROL_MAP_SYNC", actor, "CspmControlMap", "seed",
                    "mappings=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("mappings", dryRun ? seeded : new ArrayList<>(mappings.values()));
        out.put("wave", 386);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> list(Map<String, Object> body, UUID tenantId) {
        if (mappings.isEmpty()) {
            for (Map<String, Object> m : seed()) mappings.putIfAbsent(String.valueOf(m.get("id")), m);
        }
        String framework = body != null && body.get("framework") != null
                ? String.valueOf(body.get("framework")).trim().toUpperCase(Locale.ROOT) : null;
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> m : mappings.values()) {
            if (framework != null) {
                @SuppressWarnings("unchecked")
                List<String> fw = m.get("frameworks") instanceof List<?> l
                        ? l.stream().map(String::valueOf).map(s -> s.toUpperCase(Locale.ROOT)).toList()
                        : List.of();
                if (!fw.contains(framework)) continue;
            }
            items.add(m);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("mappings", items);
        out.put("wave", 386);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(map("m1", "prowler", "iam_root_mfa", "CIS AWS 1.5", "NIST AC-2", "NIS2-Art21-access"));
        list.add(map("m2", "prowler", "s3_bucket_public", "CIS AWS 2.1.5", "NIST SC-7", "NIS2-Art21-network"));
        list.add(map("m3", "kubescape", "C-0016", "CIS K8s 5.2.1", "NIST CM-6", "NIS2-Art21-system"));
        list.add(map("m4", "checkov", "CKV_AWS_20", "CIS AWS 2.1.1", "NIST SC-28", "NIS2-Art21-crypto"));
        list.add(map("m5", "scoutsuite", "sg-ssh-world", "CIS AWS 5.2", "NIST SC-7", "NIS2-Art21-network"));
        list.add(map("m6", "openscap", "sshd_disable_root_login", "CIS Linux 5.2.10", "NIST AC-6", "NIS2-Art21-access"));
        return list;
    }

    private static Map<String, Object> map(String id, String source, String control,
                                           String cis, String nist, String nis2) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("source", source);
        m.put("controlId", control);
        m.put("cis", cis);
        m.put("nist", nist);
        m.put("nis2", nis2);
        m.put("frameworks", List.of("CIS", "NIST", "NIS2"));
        m.put("syncedAt", Instant.now().toString());
        return m;
    }
}
