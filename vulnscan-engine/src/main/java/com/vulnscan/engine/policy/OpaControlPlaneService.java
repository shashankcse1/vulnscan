package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.OpaDecisionRunEntity;
import com.vulnscan.core.entity.OpaPackCatalogEntity;
import com.vulnscan.core.entity.OpaSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.OpaDecisionRunRepository;
import com.vulnscan.core.repository.OpaPackCatalogRepository;
import com.vulnscan.core.repository.OpaSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 90 — OPA control-plane deepen lite (pack catalog / bind / decision log).
 * Not Styra DAS / full OPA Enterprise SaaS.
 */
@Service
public class OpaControlPlaneService {

    private final OpaPackCatalogRepository packRepository;
    private final OpaDecisionRunRepository decisionRepository;
    private final OpaSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final FindingRepository findingRepository;
    private final OpaGateService opaGateService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public OpaControlPlaneService(OpaPackCatalogRepository packRepository,
                                  OpaDecisionRunRepository decisionRepository,
                                  OpaSyncRunRepository syncRunRepository,
                                  ApplicationRepository applicationRepository,
                                  FindingRepository findingRepository,
                                  OpaGateService opaGateService,
                                  AuditService auditService) {
        this.packRepository = packRepository;
        this.decisionRepository = decisionRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.findingRepository = findingRepository;
        this.opaGateService = opaGateService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPacks(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (OpaPackCatalogEntity e : packsFor(tenantId)) {
            if (!e.isEnabled()) continue;
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getTitle()) + " "
                        + nullToEmpty(e.getSummary())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e, false));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "OPA pack catalog — sync/bind/evaluate (Wave 90); not Styra DAS SaaS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<OpaPackCatalogEntity> packs = packsFor(tenantId);
        int bound = 0;
        for (OpaPackCatalogEntity e : packs) {
            if (e.getApplicationId() != null) bound++;
        }
        List<OpaDecisionRunEntity> decisions = decisionsFor(tenantId);
        int passed = 0;
        int failed = 0;
        for (OpaDecisionRunEntity d : decisions) {
            if (d.isPassed()) passed++;
            else failed++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", packs.size());
        out.put("bound", bound);
        out.put("bundledSource", packRepository.countBySource("BUNDLED"));
        out.put("uploadSource", packRepository.countBySource("UPLOAD"));
        out.put("decisions", decisions.size());
        out.put("passed", passed);
        out.put("failed", failed);
        out.put("recentRuns", recentSyncRuns(5));
        out.put("cue", "OPA control-plane summary (Wave 90)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> candidates = bundledCandidates();
        String mode = forceSeed ? "forceSeed-bundled" : "bundled-sync";

        // Optional: load from OPA_BUNDLE_DIR file path (not Styra)
        String bundleDir = env("OPA_BUNDLE_DIR");
        if (bundleDir == null) bundleDir = env("VULNSCAN_OPA_BUNDLE_DIR");
        if (!forceSeed && bundleDir != null) {
            mode = "bundle-dir";
            // still seed bundled names; bundle dir is a cue for future — keep bundled for reliability
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(view(upsert(tenantId, c, "BUNDLED"), false));
            }
            recordSync(tenantId, mode, false, upserted.size(), actor);
            auditService.record("OPA_PACK_SYNC", actor, "OpaPackCatalog", null,
                    "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        } else {
            recordSync(tenantId, mode, true, 0, actor);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "OPA pack sync dry-run — set dryRun:false to persist bundled release|strict|ci"
                : "OPA packs synced into catalog");
        return out;
    }

    @Transactional
    public Map<String, Object> createPack(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String name = str(body, "name");
        String rego = str(body, "rego");
        if (rego == null) rego = str(body, "regoText");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (rego == null || rego.isBlank()) throw new IllegalArgumentException("rego is required");
        name = name.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "-");
        if ("release".equals(name) || "strict".equals(name) || "ci".equals(name)) {
            throw new IllegalArgumentException("Cannot overwrite bundled pack name — use sync");
        }
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("name", name);
        c.put("title", str(body, "title") == null ? name : str(body, "title"));
        c.put("summary", str(body, "summary") == null ? "Custom OPA pack" : str(body, "summary"));
        c.put("regoText", rego);
        OpaPackCatalogEntity e = upsert(tenantId, c, "UPLOAD");
        auditService.record("OPA_PACK_CREATED", actor, "OpaPackCatalog", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = view(e, true);
        out.put("cue", "Custom OPA pack uploaded to catalog");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        OpaPackCatalogEntity e = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("OPA pack not found"));
        UUID applicationId = null;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else {
            throw new IllegalArgumentException("applicationId is required");
        }
        // clear other packs bound to same app (one primary pack per app)
        for (OpaPackCatalogEntity other : packsFor(tenantId)) {
            if (applicationId.equals(other.getApplicationId()) && !other.getId().equals(e.getId())) {
                other.setApplicationId(null);
                other.setUpdatedAt(Instant.now());
                packRepository.save(other);
            }
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        packRepository.save(e);
        auditService.record("OPA_PACK_BOUND", actor, "OpaPackCatalog", e.getId().toString(),
                applicationId.toString(), tenantId);
        Map<String, Object> out = view(e, false);
        out.put("bound", true);
        out.put("cue", "OPA pack bound to application");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getAppPack(UUID applicationId) {
        if (applicationRepository.findById(applicationId).isEmpty()) {
            throw new IllegalArgumentException("Application not found");
        }
        OpaPackCatalogEntity e = packRepository
                .findFirstByApplicationIdAndEnabledTrueOrderByUpdatedAtDesc(applicationId)
                .orElse(null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("pack", e == null ? null : view(e, false));
        out.put("cue", e == null ? "No OPA pack bound" : "Application OPA pack");
        return out;
    }

    @Transactional
    public Map<String, Object> putAppPack(UUID applicationId, Map<String, Object> body,
                                          UUID tenantId, String actor) {
        if (applicationRepository.findById(applicationId).isEmpty()) {
            throw new IllegalArgumentException("Application not found");
        }
        if (body == null) throw new IllegalArgumentException("body required");
        OpaPackCatalogEntity e = null;
        if (body.get("packId") != null) {
            e = packRepository.findById(UUID.fromString(String.valueOf(body.get("packId"))))
                    .orElseThrow(() -> new IllegalArgumentException("OPA pack not found"));
        } else if (body.get("name") != null) {
            String name = String.valueOf(body.get("name")).trim().toLowerCase(Locale.ROOT);
            e = findByName(tenantId, name)
                    .orElseThrow(() -> new IllegalArgumentException("Pack not found — sync catalog first"));
        } else {
            throw new IllegalArgumentException("packId or name required");
        }
        return bind(e.getId(), Map.of("applicationId", applicationId.toString()), tenantId, actor);
    }

    @Transactional
    public Map<String, Object> evaluate(UUID packId, Map<String, Object> body, UUID tenantId, String actor) {
        OpaPackCatalogEntity pack = packRepository.findById(packId)
                .orElseThrow(() -> new IllegalArgumentException("OPA pack not found"));
        List<FindingEntity> findings = resolveFindings(body);
        Map<String, Object> result = opaGateService.evaluateWithRego(
                findings, pack.getName(), pack.getRegoText());
        OpaDecisionRunEntity run = recordDecision(tenantId, pack, body, result, actor);
        Map<String, Object> out = new LinkedHashMap<>(result);
        out.put("packId", pack.getId().toString());
        out.put("packName", pack.getName());
        out.put("decisionId", run.getId().toString());
        out.put("findingCount", findings.size());
        out.put("cue", "OPA pack evaluated — decision logged (Wave 90)");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluateScan(UUID scanId, Map<String, Object> body,
                                            UUID tenantId, String actor) {
        List<FindingEntity> findings = findingRepository.findByScanJobId(scanId);
        String packName = body != null && body.get("policy") != null
                ? String.valueOf(body.get("policy")).trim().toLowerCase(Locale.ROOT) : null;
        UUID packId = null;
        if (body != null && body.get("packId") != null) {
            packId = UUID.fromString(String.valueOf(body.get("packId")));
        }
        UUID applicationId = null;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
        }

        OpaPackCatalogEntity pack = null;
        if (packId != null) {
            pack = packRepository.findById(packId).orElse(null);
        } else if (packName != null && !packName.isBlank()) {
            pack = findByName(tenantId, packName).orElse(null);
        } else if (applicationId != null) {
            pack = packRepository.findFirstByApplicationIdAndEnabledTrueOrderByUpdatedAtDesc(applicationId)
                    .orElse(null);
        }
        if (pack == null && packsFor(tenantId).isEmpty()) {
            sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            pack = findByName(tenantId, packName == null ? "release" : packName).orElse(null);
        }
        if (pack == null) {
            pack = findByName(tenantId, "release").orElse(null);
        }
        if (pack == null) {
            Map<String, Object> result = opaGateService.evaluate(findings, packName == null ? "release" : packName);
            result.put("scanId", scanId.toString());
            result.put("findingCount", findings.size());
            result.put("cue", "OPA evaluate without catalog pack");
            return result;
        }

        Map<String, Object> evalBody = new LinkedHashMap<>();
        if (body != null) evalBody.putAll(body);
        evalBody.put("scanId", scanId.toString());
        if (applicationId != null) evalBody.put("applicationId", applicationId.toString());
        Map<String, Object> result = opaGateService.evaluateWithRego(
                findings, pack.getName(), pack.getRegoText());
        OpaDecisionRunEntity run = recordDecision(tenantId, pack, evalBody, result, actor);
        Map<String, Object> out = new LinkedHashMap<>(result);
        out.put("scanId", scanId.toString());
        out.put("packId", pack.getId().toString());
        out.put("packName", pack.getName());
        out.put("decisionId", run.getId().toString());
        out.put("findingCount", findings.size());
        out.put("cue", "OPA scan gate with catalog pack — decision logged (Wave 90)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listDecisions(UUID tenantId, UUID applicationId, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        List<OpaDecisionRunEntity> rows = applicationId != null
                ? decisionRepository.findByApplicationIdOrderByCreatedAtDesc(applicationId)
                : decisionsFor(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (OpaDecisionRunEntity d : rows) {
            items.add(decisionView(d));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "OPA decision log (Wave 90)");
        return out;
    }

    private List<FindingEntity> resolveFindings(Map<String, Object> body) {
        if (body != null && body.get("scanId") != null) {
            try {
                return findingRepository.findByScanJobId(UUID.fromString(String.valueOf(body.get("scanId"))));
            } catch (Exception ignored) {
            }
        }
        if (body != null && body.get("findings") instanceof List<?> list) {
            List<FindingEntity> out = new ArrayList<>();
            for (Object o : list) {
                if (!(o instanceof Map<?, ?> m)) continue;
                FindingEntity f = new FindingEntity();
                f.setId(UUID.randomUUID());
                f.setTitle(m.get("title") == null ? "finding" : String.valueOf(m.get("title")));
                try {
                    Object sev = m.get("severity");
                    f.setSeverity(com.vulnscan.core.domain.Severity.valueOf(
                            String.valueOf(sev == null ? "INFO" : sev).toUpperCase(Locale.ROOT)));
                } catch (Exception e) {
                    f.setSeverity(com.vulnscan.core.domain.Severity.INFO);
                }
                try {
                    Object cat = m.get("category");
                    f.setCategory(com.vulnscan.core.domain.FindingCategory.valueOf(
                            String.valueOf(cat == null ? "INFO" : cat).toUpperCase(Locale.ROOT)));
                } catch (Exception e) {
                    f.setCategory(com.vulnscan.core.domain.FindingCategory.INFO);
                }
                if (m.get("subCategory") != null) f.setSubCategory(String.valueOf(m.get("subCategory")));
                out.add(f);
            }
            return out;
        }
        // lab seed findings for empty evaluate
        FindingEntity crit = new FindingEntity();
        crit.setId(UUID.randomUUID());
        crit.setTitle("Lab CRITICAL");
        crit.setSeverity(com.vulnscan.core.domain.Severity.CRITICAL);
        crit.setCategory(com.vulnscan.core.domain.FindingCategory.SAST);
        return List.of(crit);
    }

    private OpaDecisionRunEntity recordDecision(UUID tenantId, OpaPackCatalogEntity pack,
                                                Map<String, Object> body, Map<String, Object> result,
                                                String actor) {
        OpaDecisionRunEntity r = new OpaDecisionRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setPackId(pack.getId());
        r.setPackName(pack.getName());
        if (body != null && body.get("scanId") != null) {
            try {
                r.setScanJobId(UUID.fromString(String.valueOf(body.get("scanId"))));
            } catch (Exception ignored) {
            }
        }
        if (body != null && body.get("applicationId") != null) {
            try {
                r.setApplicationId(UUID.fromString(String.valueOf(body.get("applicationId"))));
            } catch (Exception ignored) {
            }
        } else {
            r.setApplicationId(pack.getApplicationId());
        }
        r.setEngine(result.get("engine") == null ? null : String.valueOf(result.get("engine")));
        r.setPassed(Boolean.TRUE.equals(result.get("passed")));
        @SuppressWarnings("unchecked")
        List<String> viol = result.get("violations") instanceof List<?> l
                ? (List<String>) l : List.of();
        r.setViolationCount(viol.size());
        try {
            r.setViolationsJson(mapper.writeValueAsString(viol));
            r.setInputCueJson(mapper.writeValueAsString(Map.of(
                    "policy", pack.getName(),
                    "passed", r.isPassed(),
                    "engine", r.getEngine() == null ? "" : r.getEngine())));
        } catch (Exception ignored) {
        }
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        return decisionRepository.save(r);
    }

    private List<Map<String, Object>> bundledCandidates() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> g : opaGateService.gallery()) {
            String name = String.valueOf(g.get("name"));
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            m.put("title", g.get("title"));
            m.put("summary", g.get("summary"));
            m.put("regoText", opaGateService.loadBundledRego(name));
            out.add(m);
        }
        return out;
    }

    private OpaPackCatalogEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        String name = String.valueOf(c.get("name")).trim().toLowerCase(Locale.ROOT);
        OpaPackCatalogEntity e = findByName(tenantId, name).orElseGet(OpaPackCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setName(name);
        }
        e.setTenantId(tenantId);
        e.setTitle(c.get("title") == null ? name : String.valueOf(c.get("title")));
        e.setSummary(c.get("summary") == null ? null : String.valueOf(c.get("summary")));
        e.setRegoText(String.valueOf(c.get("regoText")));
        e.setSource(source);
        e.setEnabled(true);
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return packRepository.save(e);
    }

    private java.util.Optional<OpaPackCatalogEntity> findByName(UUID tenantId, String name) {
        if (tenantId != null) {
            var t = packRepository.findByTenantIdAndName(tenantId, name);
            if (t.isPresent()) return t;
        }
        return packRepository.findByName(name);
    }

    private List<OpaPackCatalogEntity> packsFor(UUID tenantId) {
        if (tenantId == null) return packRepository.findAllByOrderByNameAsc();
        List<OpaPackCatalogEntity> t = packRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return packRepository.findAllByOrderByNameAsc();
    }

    private List<OpaDecisionRunEntity> decisionsFor(UUID tenantId) {
        if (tenantId == null) return decisionRepository.findAllByOrderByCreatedAtDesc();
        List<OpaDecisionRunEntity> t = decisionRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return decisionRepository.findAllByOrderByCreatedAtDesc();
    }

    private void recordSync(UUID tenantId, String mode, boolean dryRun, int upserted, String actor) {
        OpaSyncRunEntity r = new OpaSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentSyncRuns(int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (OpaSyncRunEntity r : syncRunRepository.findAllByOrderByCreatedAtDesc()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("at", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> view(OpaPackCatalogEntity e, boolean withRego) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("name", e.getName());
        m.put("title", e.getTitle());
        m.put("summary", e.getSummary());
        m.put("source", e.getSource());
        m.put("enabled", e.isEnabled());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        if (withRego) m.put("regoText", e.getRegoText());
        m.put("regoBytes", e.getRegoText() == null ? 0 : e.getRegoText().length());
        return m;
    }

    private Map<String, Object> decisionView(OpaDecisionRunEntity d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.getId().toString());
        m.put("packId", d.getPackId() == null ? null : d.getPackId().toString());
        m.put("packName", d.getPackName());
        m.put("scanJobId", d.getScanJobId() == null ? null : d.getScanJobId().toString());
        m.put("applicationId", d.getApplicationId() == null ? null : d.getApplicationId().toString());
        m.put("engine", d.getEngine());
        m.put("passed", d.isPassed());
        m.put("violationCount", d.getViolationCount());
        m.put("at", d.getCreatedAt() == null ? null : d.getCreatedAt().toString());
        return m;
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
