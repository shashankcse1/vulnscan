package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AirGapBundleRunEntity;
import com.vulnscan.core.entity.AirGapDomainStateEntity;
import com.vulnscan.core.repository.AirGapBundleRunRepository;
import com.vulnscan.core.repository.AirGapDomainStateRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.osv.OsvFeedMirrorSyncService;
import com.vulnscan.engine.vex.OpenVexCatalogSyncService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

/**
 * Wave 128 — Air-gap catalog appliance control plane.
 * Offline policy/vuln catalog bundle sync kit — not physical hardware / not commercial air-gap SaaS.
 */
@Service
public class AirGapCatalogApplianceService {

    private static final String CUE =
            "Air-gap catalog bundle sync kit — not physical appliance / not commercial air-gap sync SaaS";
    private static final String APPLIANCE = "air-gap-catalog-lite";
    private static final Duration STALE_AFTER = Duration.ofDays(30);
    private static final Duration READY_WITHIN = Duration.ofDays(7);
    /** Wave 187 — default freshness SLA applied to a domain the first time it is verified. */
    private static final int DEFAULT_MAX_AGE_DAYS = 7;

    private final AirGapBundleRunRepository runRepository;
    private final AirGapDomainStateRepository stateRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper;
    private final List<CatalogDomain> domains;

    public AirGapCatalogApplianceService(AirGapBundleRunRepository runRepository,
                                         AirGapDomainStateRepository stateRepository,
                                         AuditService auditService,
                                         ObjectMapper mapper,
                                         @Autowired(required = false) OsvFeedMirrorSyncService osv,
                                         @Autowired(required = false) TrivyDbCatalogSyncService trivy,
                                         @Autowired(required = false) GrypeDbCatalogSyncService grype,
                                         @Autowired(required = false) GitleaksCatalogSyncService gitleaks,
                                         @Autowired(required = false) HadolintCatalogSyncService hadolint,
                                         @Autowired(required = false) DockleCatalogSyncService dockle,
                                         @Autowired(required = false) TerrascanCatalogSyncService terrascan,
                                         @Autowired(required = false) KicsCatalogSyncService kics,
                                         @Autowired(required = false) KyvernoCatalogSyncService kyverno,
                                         @Autowired(required = false) KubescapeCatalogSyncService kubescape,
                                         @Autowired(required = false) FalcoCatalogSyncService falco,
                                         @Autowired(required = false) OsqueryCatalogSyncService osquery,
                                         @Autowired(required = false) WazuhCatalogSyncService wazuh,
                                         @Autowired(required = false) ChainguardCatalogSyncService chainguard,
                                         @Autowired(required = false) CosignCatalogSyncService cosign,
                                         @Autowired(required = false) OpenVexCatalogSyncService openvex,
                                         @Autowired(required = false) KubeBenchCatalogSyncService kubeBench,
                                         @Autowired(required = false) ProwlerCatalogSyncService prowler) {
        this.runRepository = runRepository;
        this.stateRepository = stateRepository;
        this.auditService = auditService;
        this.mapper = mapper;
        this.domains = buildDomains(osv, trivy, grype, gitleaks, hadolint, dockle, terrascan, kics,
                kyverno, kubescape, falco, osquery, wazuh, chainguard, cosign, openvex, kubeBench, prowler);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> manifest(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (CatalogDomain d : domains) {
            Map<String, Object> probe = probeDomain(d, tenantId, false);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("domain", d.id);
            row.put("label", d.label);
            row.put("available", d.available);
            row.put("status", probe.get("status"));
            row.put("itemCount", probe.get("itemCount"));
            row.put("lastSyncedAt", probe.get("lastSyncedAt"));
            items.add(row);
        }
        Map<String, Object> out = applianceShell();
        out.put("domainCount", items.size());
        out.put("domains", items);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        int ready = 0;
        int stale = 0;
        int missing = 0;
        int seeded = 0;
        Instant lastBundleAt = null;
        List<Map<String, Object>> domainRows = new ArrayList<>();
        for (CatalogDomain d : domains) {
            Map<String, Object> probe = probeDomain(d, tenantId, true);
            String status = String.valueOf(probe.get("status"));
            switch (status) {
                case "READY" -> ready++;
                case "STALE" -> stale++;
                case "SEEDED" -> seeded++;
                default -> missing++;
            }
            Instant synced = parseInstant(probe.get("lastSyncedAt"));
            if (synced != null && (lastBundleAt == null || synced.isAfter(lastBundleAt))) {
                lastBundleAt = synced;
            }
            domainRows.add(probe);
        }
        for (AirGapBundleRunEntity run : loadRecentRuns(tenantId, 1)) {
            if (lastBundleAt == null || run.getCreatedAt().isAfter(lastBundleAt)) {
                lastBundleAt = run.getCreatedAt();
            }
        }
        Map<String, Object> out = applianceShell();
        out.put("ready", ready);
        out.put("stale", stale);
        out.put("missing", missing);
        out.put("seeded", seeded);
        out.put("lastBundleAt", lastBundleAt == null ? null : lastBundleAt.toString());
        out.put("domains", domainRows);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> planBundle(Map<String, Object> body, UUID tenantId) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<String> selected = resolveDomains(body);
        List<Map<String, Object>> planned = new ArrayList<>();
        for (String id : selected) {
            CatalogDomain d = domainById(id);
            if (d == null) continue;
            Map<String, Object> probe = probeDomain(d, tenantId, true);
            Map<String, Object> row = new LinkedHashMap<>(probe);
            row.put("wouldSync", d.available && (forceSeed || !"READY".equals(probe.get("status"))));
            planned.add(row);
        }
        Map<String, Object> out = applianceShell();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("planned", planned);
        out.put("count", planned.size());
        out.put("cue", dryRun
                ? "Dry-run bundle plan — select catalogs to seed for offline/air-gap use"
                : "Bundle plan (non-dry) — use POST /bundle/sync to execute");
        return out;
    }

    @Transactional
    public Map<String, Object> syncBundle(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<String> selected = resolveDomains(body);
        Map<String, Object> syncBody = Map.of("forceSeed", forceSeed, "dryRun", dryRun);

        List<Map<String, Object>> results = new ArrayList<>();
        int succeeded = 0;
        int failed = 0;
        for (String id : selected) {
            CatalogDomain d = domainById(id);
            if (d == null || !d.available) {
                failed++;
                results.add(resultRow(id, false, "MISSING", "catalog sync service not available"));
                continue;
            }
            if (dryRun) {
                succeeded++;
                results.add(resultRow(id, true, "PLANNED", "dry-run — would forceSeed sync"));
                continue;
            }
            try {
                Map<String, Object> r1 = d.syncPrimary.apply(syncBody, tenantId, actor);
                Map<String, Object> r2 = d.syncSecondary.apply(syncBody, tenantId, actor);
                int upserted = num(r1, "upserted") + num(r2, "upserted");
                succeeded++;
                Map<String, Object> probe = probeDomain(d, tenantId, false);
                persistDomainState(tenantId, d.id, "SEEDED", num(probe, "itemCount"), Instant.now(),
                        "forceSeed upserted=" + upserted, true);
                results.add(resultRow(id, true, "SEEDED", "upserted=" + upserted));
            } catch (Exception e) {
                failed++;
                String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                if (msg.length() > 200) msg = msg.substring(0, 200);
                persistDomainState(tenantId, d.id, "MISSING", 0, null, "sync failed: " + msg);
                results.add(resultRow(id, false, "FAILED", msg));
            }
        }

        AirGapBundleRunEntity run = new AirGapBundleRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(forceSeed ? "bundle-forceSeed" : "bundle-sync");
        run.setDryRun(dryRun);
        run.setDomainsJson(writeJson(selected));
        run.setSucceeded(succeeded);
        run.setFailed(failed);
        run.setDetail(truncate(results.toString(), 4000));
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        if (!dryRun) {
            runRepository.save(run);
            auditService.record("AIRGAP_BUNDLE_SYNC", actor, "AirGapBundle", null,
                    "succeeded=" + succeeded + " failed=" + failed + " domains=" + selected.size(), tenantId);
        }

        Map<String, Object> out = applianceShell();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("succeeded", succeeded);
        out.put("failed", failed);
        out.put("results", results);
        out.put("runId", dryRun ? null : run.getId().toString());
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportManifest(UUID tenantId) {
        Map<String, Object> sum = summary(tenantId);
        Map<String, Object> out = applianceShell();
        out.put("exportedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("ready", sum.get("ready"));
        out.put("stale", sum.get("stale"));
        out.put("missing", sum.get("missing"));
        out.put("lastBundleAt", sum.get("lastBundleAt"));
        out.put("domains", sum.get("domains"));
        out.put("cue", "USB/sneakernet export manifest — JSON only, no binary blob store");
        return out;
    }

    @Transactional
    public Map<String, Object> importManifest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean triggerSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> imported = body != null && body.get("domains") instanceof List<?> list
                ? (List<Map<String, Object>>) list : List.of();
        int marked = 0;
        List<String> domainIds = new ArrayList<>();
        for (Map<String, Object> row : imported) {
            String domain = row.get("domain") == null ? null : String.valueOf(row.get("domain"));
            if (domain == null || domain.isBlank()) continue;
            domainIds.add(domain);
            String status = row.get("status") == null ? "SEEDED" : String.valueOf(row.get("status"));
            int count = num(row, "itemCount");
            Instant synced = parseInstant(row.get("lastSyncedAt"));
            persistDomainState(tenantId, domain, status, count, synced == null ? Instant.now() : synced,
                    "imported from bundle manifest");
            marked++;
        }
        Map<String, Object> seedResult = null;
        if (triggerSeed && !domainIds.isEmpty()) {
            Map<String, Object> seedBody = new LinkedHashMap<>();
            seedBody.put("forceSeed", true);
            seedBody.put("dryRun", false);
            seedBody.put("domains", domainIds);
            seedResult = syncBundle(seedBody, tenantId, actor);
        }
        Map<String, Object> out = applianceShell();
        out.put("marked", marked);
        out.put("triggerSeed", triggerSeed);
        out.put("seedResult", seedResult);
        out.put("cue", "Import marked domains as ready — lite JSON only, no binary blob store");
        return out;
    }

    /**
     * Wave 187 — freshness SLA per catalog domain. A domain is FRESH while the age of its last
     * successful verification is inside its {@code maxAgeDays} window, STALE once it falls outside,
     * and MISSING while it has never been verified on this appliance.
     */
    @Transactional
    public Map<String, Object> freshness(UUID tenantId) {
        Instant now = Instant.now();
        List<Map<String, Object>> rows = new ArrayList<>();
        int fresh = 0;
        int stale = 0;
        int missing = 0;
        Instant oldestVerifiedAt = null;
        for (CatalogDomain d : domains) {
            AirGapDomainStateEntity state = stateRepository.findByTenantIdAndDomain(tenantId, d.id).orElse(null);
            int maxAgeDays = state == null || state.getMaxAgeDays() <= 0
                    ? DEFAULT_MAX_AGE_DAYS : state.getMaxAgeDays();
            Instant verifiedAt = state == null ? null : state.getLastVerifiedAt();

            String status;
            Double ageHours = null;
            if (verifiedAt == null) {
                status = "MISSING";
                missing++;
            } else {
                Duration age = Duration.between(verifiedAt, now);
                ageHours = Math.round(age.toMinutes() / 60.0 * 100.0) / 100.0;
                if (age.compareTo(Duration.ofDays(maxAgeDays)) > 0) {
                    status = "STALE";
                    stale++;
                } else {
                    status = "FRESH";
                    fresh++;
                }
                if (oldestVerifiedAt == null || verifiedAt.isBefore(oldestVerifiedAt)) {
                    oldestVerifiedAt = verifiedAt;
                }
            }

            if (state != null && !status.equals(state.getFreshnessStatus())) {
                state.setFreshnessStatus(status);
                state.setMaxAgeDays(maxAgeDays);
                state.setUpdatedAt(now);
                stateRepository.save(state);
            }

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("domain", d.id);
            row.put("label", d.label);
            row.put("available", d.available);
            row.put("freshnessStatus", status);
            row.put("lastVerifiedAt", verifiedAt == null ? null : verifiedAt.toString());
            row.put("ageHours", ageHours);
            row.put("maxAgeDays", maxAgeDays);
            row.put("itemCount", state == null ? 0 : state.getItemCount());
            rows.add(row);
        }

        Map<String, Object> out = applianceShell();
        out.put("domainCount", rows.size());
        out.put("freshCount", fresh);
        out.put("staleCount", stale);
        out.put("missingCount", missing);
        out.put("openStaleCount", stale);
        out.put("oldestVerifiedAt", oldestVerifiedAt == null ? null : oldestVerifiedAt.toString());
        out.put("domains", rows);
        out.put("wave", 187);
        out.put("cue", "Freshness SLA per catalog domain — clock-based staleness, not a signed timestamp authority");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> recentRuns(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 50));
        List<AirGapBundleRunEntity> rows = tenantId == null
                ? runRepository.findAllByOrderByCreatedAtDesc()
                : runRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (AirGapBundleRunEntity e : rows) {
            if (items.size() >= lim) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", e.getId().toString());
            row.put("mode", e.getMode());
            row.put("dryRun", e.isDryRun());
            row.put("succeeded", e.getSucceeded());
            row.put("failed", e.getFailed());
            row.put("domainsJson", e.getDomainsJson());
            row.put("detail", e.getDetail());
            row.put("actor", e.getActor());
            row.put("createdAt", e.getCreatedAt().toString());
            items.add(row);
        }
        Map<String, Object> out = applianceShell();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> applianceShell() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("appliance", APPLIANCE);
        return out;
    }

    private Map<String, Object> probeDomain(CatalogDomain d, UUID tenantId, boolean includeLabel) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("domain", d.id);
        if (includeLabel) row.put("label", d.label);
        row.put("available", d.available);
        if (!d.available) {
            row.put("status", "MISSING");
            row.put("itemCount", 0);
            row.put("lastSyncedAt", null);
            row.put("detail", "sync service bean not present");
            return row;
        }
        Map<String, Object> sum = safeSummary(d, tenantId);
        int itemCount = extractItemCount(sum);
        Instant lastSynced = parseInstant(sum.get("lastSyncedAt"));
        AirGapDomainStateEntity persisted = stateRepository.findByTenantIdAndDomain(tenantId, d.id).orElse(null);
        if (persisted != null && persisted.getLastSyncedAt() != null
                && (lastSynced == null || persisted.getLastSyncedAt().isAfter(lastSynced))) {
            lastSynced = persisted.getLastSyncedAt();
        }
        String status = classifyStatus(itemCount, lastSynced, persisted);
        row.put("status", status);
        row.put("itemCount", itemCount);
        row.put("lastSyncedAt", lastSynced == null ? null : lastSynced.toString());
        if (persisted != null && persisted.getDetail() != null) {
            row.put("importDetail", persisted.getDetail());
        }
        return row;
    }

    private String classifyStatus(int itemCount, Instant lastSynced, AirGapDomainStateEntity persisted) {
        if (persisted != null && "SEEDED".equals(persisted.getStatus())
                && persisted.getUpdatedAt() != null
                && persisted.getUpdatedAt().isAfter(Instant.now().minus(Duration.ofHours(1)))) {
            return "SEEDED";
        }
        if (itemCount <= 0) return "MISSING";
        if (lastSynced == null) return "STALE";
        Duration age = Duration.between(lastSynced, Instant.now());
        if (age.compareTo(STALE_AFTER) > 0) return "STALE";
        if (age.compareTo(READY_WITHIN) <= 0) return "READY";
        return "STALE";
    }

    private Map<String, Object> safeSummary(CatalogDomain d, UUID tenantId) {
        try {
            return d.summary.apply(tenantId);
        } catch (Exception e) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("error", e.getMessage());
            return out;
        }
    }

    private static int extractItemCount(Map<String, Object> sum) {
        if (sum == null || sum.isEmpty()) return 0;
        if (sum.get("localCache") instanceof Number n) return Math.max(0, n.intValue());
        int total = 0;
        for (Map.Entry<String, Object> e : sum.entrySet()) {
            if (!(e.getValue() instanceof Number num)) continue;
            String k = e.getKey().toLowerCase(Locale.ROOT);
            if (k.contains("bound") || k.contains("pulled") || k.contains("unbound")
                    || k.contains("seed") || k.contains("live") || k.contains("run")) continue;
            total += num.intValue();
        }
        return total;
    }

    private void persistDomainState(UUID tenantId, String domain, String status, int itemCount,
                                    Instant lastSyncedAt, String detail) {
        persistDomainState(tenantId, domain, status, itemCount, lastSyncedAt, detail, false);
    }

    private void persistDomainState(UUID tenantId, String domain, String status, int itemCount,
                                    Instant lastSyncedAt, String detail, boolean verified) {
        AirGapDomainStateEntity e = stateRepository.findByTenantIdAndDomain(tenantId, domain)
                .orElseGet(AirGapDomainStateEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
            e.setDomain(domain);
        }
        e.setStatus(status);
        e.setItemCount(itemCount);
        e.setLastSyncedAt(lastSyncedAt);
        e.setDetail(detail);
        e.setUpdatedAt(Instant.now());
        if (verified) {
            e.setLastVerifiedAt(Instant.now());
            e.setFreshnessStatus("FRESH");
            if (e.getMaxAgeDays() <= 0) e.setMaxAgeDays(DEFAULT_MAX_AGE_DAYS);
        }
        stateRepository.save(e);
    }

    private List<String> resolveDomains(Map<String, Object> body) {
        if (body != null && body.get("domains") instanceof List<?> list && !list.isEmpty()) {
            List<String> out = new ArrayList<>();
            for (Object o : list) {
                if (o != null) out.add(String.valueOf(o).trim().toLowerCase(Locale.ROOT));
            }
            return out;
        }
        List<String> all = new ArrayList<>();
        for (CatalogDomain d : domains) all.add(d.id);
        return all;
    }

    private CatalogDomain domainById(String id) {
        if (id == null) return null;
        String needle = id.trim().toLowerCase(Locale.ROOT);
        for (CatalogDomain d : domains) {
            if (d.id.equals(needle)) return d;
        }
        return null;
    }

    private List<AirGapBundleRunEntity> loadRecentRuns(UUID tenantId, int limit) {
        List<AirGapBundleRunEntity> rows = tenantId == null
                ? runRepository.findAllByOrderByCreatedAtDesc()
                : runRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        return rows.size() <= limit ? rows : rows.subList(0, limit);
    }

    private Map<String, Object> resultRow(String domain, boolean ok, String status, String detail) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("domain", domain);
        row.put("ok", ok);
        row.put("status", status);
        row.put("detail", detail);
        return row;
    }

    private String writeJson(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (Exception e) {
            return "[]";
        }
    }

    private static Instant parseInstant(Object v) {
        if (v == null) return null;
        try {
            return Instant.parse(String.valueOf(v));
        } catch (Exception e) {
            return null;
        }
    }

    private static int num(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return 0;
        if (m.get(key) instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(String.valueOf(m.get(key)));
        } catch (Exception e) {
            return 0;
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    @FunctionalInterface
    private interface TriSync {
        Map<String, Object> apply(Map<String, Object> body, UUID tenantId, String actor);
    }

    private static final class CatalogDomain {
        final String id;
        final String label;
        final boolean available;
        final Function<UUID, Map<String, Object>> summary;
        final TriSync syncPrimary;
        final TriSync syncSecondary;

        CatalogDomain(String id, String label, Object svc,
                      Function<UUID, Map<String, Object>> summary,
                      TriSync syncPrimary, TriSync syncSecondary) {
            this.id = id;
            this.label = label;
            this.available = svc != null;
            this.summary = summary;
            this.syncPrimary = syncPrimary;
            this.syncSecondary = syncSecondary;
        }
    }

    private static List<CatalogDomain> buildDomains(Object osv, Object trivy, Object grype, Object gitleaks,
                                                    Object hadolint, Object dockle, Object terrascan, Object kics,
                                                    Object kyverno, Object kubescape, Object falco, Object osquery,
                                                    Object wazuh, Object chainguard, Object cosign, Object openvex,
                                                    Object kubeBench, Object prowler) {
        List<CatalogDomain> list = new ArrayList<>();
        if (osv instanceof OsvFeedMirrorSyncService s) {
            list.add(new CatalogDomain("osv", "OSV feed mirror", s, s::summary,
                    s::syncEcosystems, s::syncAdvisories));
        } else {
            list.add(missing("osv", "OSV feed mirror"));
        }
        if (trivy instanceof TrivyDbCatalogSyncService s) {
            list.add(new CatalogDomain("trivy-db", "Trivy vulnerability DB", s, s::summary,
                    s::syncMirrors, s::syncAdvisories));
        } else {
            list.add(missing("trivy-db", "Trivy vulnerability DB"));
        }
        if (grype instanceof GrypeDbCatalogSyncService s) {
            list.add(new CatalogDomain("grype", "Grype vulnerability DB", s, s::summary,
                    s::syncMirrors, s::syncAdvisories));
        } else {
            list.add(missing("grype", "Grype vulnerability DB"));
        }
        if (gitleaks instanceof GitleaksCatalogSyncService s) {
            list.add(new CatalogDomain("gitleaks", "Gitleaks rules", s, s::summary,
                    s::syncConfigs, s::syncRules));
        } else {
            list.add(missing("gitleaks", "Gitleaks rules"));
        }
        if (hadolint instanceof HadolintCatalogSyncService s) {
            list.add(new CatalogDomain("hadolint", "Hadolint Dockerfile rules", s, s::summary,
                    s::syncConfigs, s::syncRules));
        } else {
            list.add(missing("hadolint", "Hadolint Dockerfile rules"));
        }
        if (dockle instanceof DockleCatalogSyncService s) {
            list.add(new CatalogDomain("dockle", "Dockle CIS Docker checks", s, s::summary,
                    s::syncBenchmarks, s::syncChecks));
        } else {
            list.add(missing("dockle", "Dockle CIS Docker checks"));
        }
        if (terrascan instanceof TerrascanCatalogSyncService s) {
            list.add(new CatalogDomain("terrascan", "Terrascan/tfsec IaC policies", s, s::summary,
                    s::syncPacks, s::syncPolicies));
        } else {
            list.add(missing("terrascan", "Terrascan/tfsec IaC policies"));
        }
        if (kics instanceof KicsCatalogSyncService s) {
            list.add(new CatalogDomain("kics", "KICS IaC queries", s, s::summary,
                    s::syncPacks, s::syncQueries));
        } else {
            list.add(missing("kics", "KICS IaC queries"));
        }
        if (kyverno instanceof KyvernoCatalogSyncService s) {
            list.add(new CatalogDomain("kyverno", "Kyverno/Gatekeeper policies", s, s::summary,
                    s::syncPacks, s::syncRules));
        } else {
            list.add(missing("kyverno", "Kyverno/Gatekeeper policies"));
        }
        if (kubescape instanceof KubescapeCatalogSyncService s) {
            list.add(new CatalogDomain("kubescape", "Kubescape frameworks", s, s::summary,
                    s::syncFrameworks, s::syncControls));
        } else {
            list.add(missing("kubescape", "Kubescape frameworks"));
        }
        if (falco instanceof FalcoCatalogSyncService s) {
            list.add(new CatalogDomain("falco", "Falco rules", s, s::summary,
                    s::syncPacks, s::syncRules));
        } else {
            list.add(missing("falco", "Falco rules"));
        }
        if (osquery instanceof OsqueryCatalogSyncService s) {
            list.add(new CatalogDomain("osquery", "osquery packs", s, s::summary,
                    s::syncPacks, s::syncQueries));
        } else {
            list.add(missing("osquery", "osquery packs"));
        }
        if (wazuh instanceof WazuhCatalogSyncService s) {
            list.add(new CatalogDomain("wazuh", "Wazuh rules", s, s::summary,
                    s::syncPacks, s::syncRules));
        } else {
            list.add(missing("wazuh", "Wazuh rules"));
        }
        if (chainguard instanceof ChainguardCatalogSyncService s) {
            list.add(new CatalogDomain("chainguard", "Chainguard base images", s, s::summary,
                    s::syncCatalogs, s::syncImages));
        } else {
            list.add(missing("chainguard", "Chainguard base images"));
        }
        if (cosign instanceof CosignCatalogSyncService s) {
            list.add(new CatalogDomain("cosign", "Cosign trust policies", s, s::summary,
                    s::syncPolicies, s::syncKeys));
        } else {
            list.add(missing("cosign", "Cosign trust policies"));
        }
        if (openvex instanceof OpenVexCatalogSyncService s) {
            list.add(new CatalogDomain("openvex", "OpenVEX documents", s, s::summary,
                    s::syncDocuments, s::syncStatements));
        } else {
            list.add(missing("openvex", "OpenVEX documents"));
        }
        if (kubeBench instanceof KubeBenchCatalogSyncService s) {
            list.add(new CatalogDomain("kube-bench", "kube-bench CIS benchmarks", s, s::summary,
                    s::syncBenchmarks, s::syncControls));
        } else {
            list.add(missing("kube-bench", "kube-bench CIS benchmarks"));
        }
        if (prowler instanceof ProwlerCatalogSyncService s) {
            list.add(new CatalogDomain("prowler", "Prowler CSPM checks", s, s::summary,
                    s::syncProviders, s::syncChecks));
        } else {
            list.add(missing("prowler", "Prowler CSPM checks"));
        }
        return list;
    }

    private static CatalogDomain missing(String id, String label) {
        return new CatalogDomain(id, label, null, tid -> Map.of(), (b, t, a) -> Map.of(), (b, t, a) -> Map.of());
    }
}
