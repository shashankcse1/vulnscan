package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.policy.OpaControlPlaneService;
import org.springframework.beans.factory.ObjectProvider;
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
 * Wave 411 — Versioned policy pack store lite (Rego + CEL cues).
 * Not OPA SaaS / not Styra / not full GRC policy CMS.
 */
@Service
public class CiPolicyPackStoreService {

    public static final String CUE =
            "CI policy pack store lite — versioned Rego/CEL cues; not OPA SaaS / not Styra";

    private final ObjectProvider<OpaControlPlaneService> opaProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> packs = new ConcurrentHashMap<>();

    public CiPolicyPackStoreService(ObjectProvider<OpaControlPlaneService> opaProvider,
                                    AuditService auditService) {
        this.opaProvider = opaProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> seeded = forceSeed ? seed() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> p : seeded) packs.put(String.valueOf(p.get("id")), p);
            auditService.record("CI_POLICY_PACK_SYNC", actor, "CiPolicyPackStore", "seed",
                    "packs=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("packs", dryRun ? seeded : new ArrayList<>(packs.values()));
        out.put("wave", 411);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> list(UUID tenantId) {
        if (packs.isEmpty()) {
            for (Map<String, Object> p : seed()) packs.putIfAbsent(String.valueOf(p.get("id")), p);
        }
        OpaControlPlaneService opa = opaProvider.getIfAvailable();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", packs.size());
        out.put("packs", new ArrayList<>(packs.values()));
        out.put("opaControlPlane", opa != null);
        out.put("wave", 411);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> bind(String packId, Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (packs.isEmpty()) sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        Map<String, Object> pack = packs.get(packId);
        if (pack == null) {
            pack = packs.values().stream().findFirst().orElse(seed().get(0));
        }
        Map<String, Object> bound = new LinkedHashMap<>(pack);
        bound.put("bound", true);
        bound.put("boundTarget", body != null ? body.getOrDefault("target", "ci-default") : "ci-default");
        bound.put("boundAt", Instant.now().toString());
        if (!dryRun) {
            packs.put(String.valueOf(bound.get("id")), bound);
            auditService.record("CI_POLICY_PACK_BIND", actor, "CiPolicyPackStore",
                    String.valueOf(bound.get("id")), "bound", tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("pack", bound);
        out.put("wave", 411);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(pack("ci-release", "1.0.0", "REGO", "policies/opa/release.rego", "release gate"));
        list.add(pack("ci-strict", "1.0.0", "REGO", "policies/opa/strict.rego", "strict gate"));
        list.add(pack("ci-pipeline", "1.1.0", "REGO", "policies/opa/ci.rego", "CI pipeline pack"));
        list.add(pack("component-cel", "0.2.0", "CEL", "component-policy-cel", "SBOM component CEL-lite"));
        return list;
    }

    private static Map<String, Object> pack(String id, String version, String kind, String ref, String title) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("version", version);
        m.put("kind", kind.toUpperCase(Locale.ROOT));
        m.put("ref", ref);
        m.put("title", title);
        m.put("bound", false);
        m.put("syncedAt", Instant.now().toString());
        return m;
    }
}
