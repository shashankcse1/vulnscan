package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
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
 * Wave 288 — NIS2 Art.21 measures library lite (in-memory per tenant JVM).
 * Not full ISMS / not ServiceNow GRC / not ENISA filing.
 */
@Service
public class Nis2Art21MeasuresService {

    public static final String CUE =
            "NIS2 Art.21 measures library lite — in-memory lab catalog; not full ISMS / not ENISA filing";

    private final ConcurrentHashMap<UUID, List<Map<String, Object>>> measures = new ConcurrentHashMap<>();
    private final ObjectProvider<CvdDisclosureService> cvdServiceProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;
    private final ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider;
    private final AuditService auditService;

    public Nis2Art21MeasuresService(ObjectProvider<CvdDisclosureService> cvdServiceProvider,
                                    ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider,
                                    ObjectProvider<Nis2IncidentNotificationService> incidentServiceProvider,
                                    AuditService auditService) {
        this.cvdServiceProvider = cvdServiceProvider;
        this.capsuleServiceProvider = capsuleServiceProvider;
        this.incidentServiceProvider = incidentServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> list(UUID tenantId) {
        List<Map<String, Object>> items = measuresFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("measures", items);
        out.put("wave", 288);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        List<Map<String, Object>> items = measuresFor(tenantId);
        int present = 0, gap = 0, unknown = 0;
        for (Map<String, Object> m : items) {
            switch (String.valueOf(m.get("status"))) {
                case "PRESENT" -> present++;
                case "GAP" -> gap++;
                default -> unknown++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("measures", items.size());
        out.put("present", present);
        out.put("gap", gap);
        out.put("unknown", unknown);
        out.put("wave", 288);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> readiness(UUID tenantId) {
        List<Map<String, Object>> items = measuresFor(tenantId);
        int total = items.size();
        int present = 0;
        for (Map<String, Object> m : items) {
            if ("PRESENT".equals(m.get("status"))) present++;
        }
        double score = total == 0 ? 0.0
                : Math.round(100.0 * present / total * 10.0) / 10.0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("measuresTotal", total);
        out.put("measuresPresent", present);
        out.put("wave", 288);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> seeds = forceSeed ? seedMeasures() : List.of();
        if (!dryRun && forceSeed) {
            measures.put(tenantKey(tenantId), copyMeasures(seeds));
            auditService.record("NIS2_ART21_MEASURES_SYNC", actor, "Nis2Art21Measures", null,
                    "measures=" + seeds.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : seeds.size());
        out.put("measures", dryRun ? seeds : measuresFor(tenantId));
        out.put("wave", 288);
        out.put("cue", dryRun
                ? "Would seed NIS2 Art.21 measures library (in-memory lab lite)"
                : CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        List<Map<String, Object>> items = copyMeasures(measuresFor(tenantId));
        int evaluated = 0;
        for (Map<String, Object> m : items) {
            String code = String.valueOf(m.get("code"));
            String status = probeMeasure(code, tenantId);
            m.put("status", status);
            m.put("evaluatedAt", Instant.now().toString());
            evaluated++;
        }
        if (body == null || body.get("dryRun") == null
                || !Boolean.parseBoolean(String.valueOf(body.get("dryRun")))) {
            measures.put(tenantKey(tenantId), items);
            auditService.record("NIS2_ART21_MEASURES_EVALUATE", actor, "Nis2Art21Measures", null,
                    "evaluated=" + evaluated, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluated", evaluated);
        out.put("measures", items);
        out.put("readiness", readinessFrom(items));
        out.put("wave", 288);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> export(UUID tenantId) {
        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("format", "NIS2_ART21_MEASURES_EXPORT");
        pack.put("wave", 288);
        pack.put("generatedAt", Instant.now().toString());
        pack.put("tenantId", tenantId == null ? null : tenantId.toString());
        pack.put("summary", summary(tenantId));
        pack.put("measures", measuresFor(tenantId));
        pack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", pack);
        out.put("wave", 288);
        out.put("cue", CUE);
        return out;
    }

    /** Apply Kubescape failed-control evidence cues to Art.21 measures (Wave 294). */
    public List<Map<String, Object>> applyEvidenceFromKubescape(List<Map<String, Object>> mappings,
                                                                  UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "Kubescape control", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_KUBESCAPE", 294);
    }

    /** Apply Prowler failed-check evidence cues to Art.21 measures (Wave 308). */
    public List<Map<String, Object>> applyEvidenceFromProwler(List<Map<String, Object>> mappings,
                                                                UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "Prowler check", "checkId",
                "NIS2_ART21_EVIDENCE_FROM_PROWLER", 308);
    }

    /** Apply kube-bench failed-control evidence cues to Art.21 measures (Wave 317). */
    public List<Map<String, Object>> applyEvidenceFromKubeBench(List<Map<String, Object>> mappings,
                                                                  UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "kube-bench control", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_KUBE_BENCH", 317);
    }

    /** Apply Gatekeeper finding evidence cues to Art.21 measures (Wave 324). */
    public List<Map<String, Object>> applyEvidenceFromGatekeeper(List<Map<String, Object>> mappings,
                                                                   UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "Gatekeeper rule", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_GATEKEEPER", 324);
    }

    /** Apply Kyverno finding evidence cues to Art.21 measures (Wave 325). */
    public List<Map<String, Object>> applyEvidenceFromKyverno(List<Map<String, Object>> mappings,
                                                                UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "Kyverno policy", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_KYVERNO", 325);
    }

    /** Apply kube-hunter finding evidence cues to Art.21 measures (Wave 336). */
    public List<Map<String, Object>> applyEvidenceFromKubeHunter(List<Map<String, Object>> mappings,
                                                                   UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "kube-hunter vuln", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_KUBE_HUNTER", 336);
    }

    /** Apply osquery finding evidence cues to Art.21 measures (Wave 337). */
    public List<Map<String, Object>> applyEvidenceFromOsquery(List<Map<String, Object>> mappings,
                                                                UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "osquery query", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_OSQUERY", 337);
    }

    /** Apply Falco finding evidence cues to Art.21 measures (Wave 340). */
    public List<Map<String, Object>> applyEvidenceFromFalco(List<Map<String, Object>> mappings,
                                                              UUID tenantId, String actor) {
        return applyEvidence(mappings, tenantId, actor, "Falco rule", "controlId",
                "NIS2_ART21_EVIDENCE_FROM_FALCO", 340);
    }

    private List<Map<String, Object>> applyEvidence(List<Map<String, Object>> mappings,
                                                    UUID tenantId, String actor,
                                                    String sourceLabel, String idKey,
                                                    String auditEvent, int wave) {
        List<Map<String, Object>> items = copyMeasures(measuresFor(tenantId));
        List<Map<String, Object>> updated = new ArrayList<>();
        for (Map<String, Object> mapping : mappings) {
            String code = String.valueOf(mapping.get("measureCode"));
            for (Map<String, Object> m : items) {
                if (!code.equals(m.get("code"))) continue;
                m.put("status", "PRESENT");
                m.put("evidenceCue", sourceLabel + " " + mapping.get(idKey)
                        + " failed — mapped to " + code + " (Wave " + wave + " catalog-eval)");
                m.put("evaluatedAt", Instant.now().toString());
                updated.add(new LinkedHashMap<>(m));
                break;
            }
        }
        if (!updated.isEmpty()) {
            measures.put(tenantKey(tenantId), items);
            auditService.record(auditEvent, actor, "Nis2Art21Measures", null,
                    "updated=" + updated.size(), tenantId);
        }
        return updated;
    }

    /** Excerpt for authority pack payloads. */
    public Map<String, Object> excerpt(UUID tenantId) {
        Map<String, Object> s = summary(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("present", s.get("present"));
        out.put("gap", s.get("gap"));
        out.put("measures", s.get("measures"));
        out.put("wave", 288);
        return out;
    }

    private String probeMeasure(String code, UUID tenantId) {
        try {
            return switch (code) {
                case "VULN_HANDLING" -> probeCvd(tenantId);
                case "INCIDENT_HANDLING" -> probeIncidents(tenantId);
                case "CRYPTO", "ACCESS_CONTROL" -> probeCapsule(tenantId);
                default -> "UNKNOWN";
            };
        } catch (Exception ignored) {
            return "UNKNOWN";
        }
    }

    private String probeCvd(UUID tenantId) {
        CvdDisclosureService svc = cvdServiceProvider.getIfAvailable();
        if (svc == null) return "UNKNOWN";
        Map<String, Object> s = svc.summary(tenantId);
        int total = intVal(s.get("open")) + intVal(s.get("disclosed")) + intVal(s.get("withdrawn"));
        return total > 0 ? "PRESENT" : "GAP";
    }

    private String probeIncidents(UUID tenantId) {
        Nis2IncidentNotificationService svc = incidentServiceProvider.getIfAvailable();
        if (svc == null) return "UNKNOWN";
        Map<String, Object> s = svc.summary(tenantId);
        return intVal(s.get("total")) > 0 ? "PRESENT" : "GAP";
    }

    private String probeCapsule(UUID tenantId) {
        SignedEvidenceCapsuleService svc = capsuleServiceProvider.getIfAvailable();
        if (svc == null) return "UNKNOWN";
        Map<String, Object> s = svc.summary(tenantId);
        return intVal(s.get("sealed")) > 0 ? "PRESENT" : "GAP";
    }

    private static int intVal(Object o) {
        return o instanceof Number n ? n.intValue() : 0;
    }

    private Map<String, Object> readinessFrom(List<Map<String, Object>> items) {
        int present = 0;
        for (Map<String, Object> m : items) {
            if ("PRESENT".equals(m.get("status"))) present++;
        }
        double score = items.isEmpty() ? 0.0
                : Math.round(100.0 * present / items.size() * 10.0) / 10.0;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("measuresPresent", present);
        out.put("measuresTotal", items.size());
        return out;
    }

    private List<Map<String, Object>> measuresFor(UUID tenantId) {
        List<Map<String, Object>> stored = measures.get(tenantKey(tenantId));
        if (stored != null && !stored.isEmpty()) return copyMeasures(stored);
        return copyMeasures(seedMeasures());
    }

    private static UUID tenantKey(UUID tenantId) {
        return tenantId == null ? UUID.fromString("00000000-0000-0000-0000-000000000000") : tenantId;
    }

    private static List<Map<String, Object>> seedMeasures() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(measure("RISK_ANALYSIS", "Risk analysis policy", "GOVERNANCE", "UNKNOWN",
                "Document risk analysis methodology — not full GRC SaaS"));
        out.add(measure("INCIDENT_HANDLING", "Incident handling procedures", "OPERATIONS", "UNKNOWN",
                "NIS2 incident notification service + authority packs (Wave 138/150)"));
        out.add(measure("BC_DR", "Business continuity and disaster recovery", "RESILIENCE", "UNKNOWN",
                "BC/DR runbook cues — not full BCP product"));
        out.add(measure("SUPPLY_CHAIN", "Supply chain security", "SUPPLY_CHAIN", "UNKNOWN",
                "SBOM + third-party risk linkage — not full TPRM SaaS"));
        out.add(measure("ACCESS_CONTROL", "Access control and identity management", "ACCESS", "UNKNOWN",
                "SSO session control + RBAC cues (Wave 93/96)"));
        out.add(measure("CRYPTO", "Cryptography and key management", "CRYPTO", "UNKNOWN",
                "Signed evidence capsule + tenant crypto envelope (Wave 137/197)"));
        out.add(measure("VULN_HANDLING", "Vulnerability handling", "VULNERABILITY", "UNKNOWN",
                "CVD disclosure service + reporter intake (Wave 133/144)"));
        out.add(measure("CYBER_HYGIENE", "Cyber hygiene and awareness", "HYGIENE", "UNKNOWN",
                "Security awareness training cue — not LMS SaaS"));
        out.add(measure("MFA_PRIVILEGED", "MFA for privileged accounts", "ACCESS", "UNKNOWN",
                "Privileged access MFA policy cue — not IdP product"));
        return out;
    }

    private static Map<String, Object> measure(String code, String title, String family,
                                               String status, String evidenceCue) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("code", code);
        m.put("title", title);
        m.put("family", family);
        m.put("status", status);
        m.put("evidenceCue", evidenceCue);
        m.put("seededAt", Instant.now().toString());
        return m;
    }

    private static List<Map<String, Object>> copyMeasures(List<Map<String, Object>> source) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> e : source) {
            out.add(new LinkedHashMap<>(e));
        }
        return out;
    }
}
