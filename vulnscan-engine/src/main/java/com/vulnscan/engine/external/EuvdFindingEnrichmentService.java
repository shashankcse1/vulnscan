package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.EuvdAdvisoryCacheEntity;
import com.vulnscan.core.entity.EuvdFindingEnrichmentEntity;
import com.vulnscan.core.entity.EuvdFindingEnrichmentSyncRunEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.EuvdAdvisoryCacheRepository;
import com.vulnscan.core.repository.EuvdFindingEnrichmentRepository;
import com.vulnscan.core.repository.EuvdFindingEnrichmentSyncRunRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 153 — EUVD ↔ finding enrichment bridge lite.
 * Enrich open findings with EUVD advisory cache hits (Wave 136) for EU readiness cue.
 * Not ENISA EUVD SaaS / not full TIP / not NVD replacement.
 */
@Service
public class EuvdFindingEnrichmentService {

    public static final String CUE =
            "EUVD finding enrichment bridge lite — not ENISA EUVD SaaS / not full TIP / not NVD replacement";

    private static final String LAB_CVE = "CVE-2021-44228";
    private static final String LAB_FINGERPRINT = "wave153-euvd-lab-log4j";

    private final EuvdFindingEnrichmentRepository enrichmentRepository;
    private final EuvdFindingEnrichmentSyncRunRepository syncRunRepository;
    private final EuvdAdvisoryCacheRepository cacheRepository;
    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuvdCatalogSyncService> catalogSyncProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuvdFindingEnrichmentService(EuvdFindingEnrichmentRepository enrichmentRepository,
                                        EuvdFindingEnrichmentSyncRunRepository syncRunRepository,
                                        EuvdAdvisoryCacheRepository cacheRepository,
                                        FindingRepository findingRepository,
                                        ScanJobRepository scanJobRepository,
                                        AuditService auditService,
                                        ObjectProvider<EuvdCatalogSyncService> catalogSyncProvider) {
        this.enrichmentRepository = enrichmentRepository;
        this.syncRunRepository = syncRunRepository;
        this.cacheRepository = cacheRepository;
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
        this.auditService = auditService;
        this.catalogSyncProvider = catalogSyncProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String status, String q, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuvdFindingEnrichmentEntity e : enrichmentsFor(tenantId)) {
            if (st != null && !st.equals(e.getStatus())) continue;
            if (needle != null) {
                String hay = (e.getCve() + " " + nullToEmpty(e.getEuvdId()) + " "
                        + nullToEmpty(e.getAdvisoryTitle()) + " " + e.getStatus())
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(enrichmentView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("euvdEnrichment", "lite");
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuvdFindingEnrichmentEntity> all = enrichmentsFor(tenantId);
        int matched = 0, miss = 0, stale = 0;
        Instant lastEnriched = null;
        for (EuvdFindingEnrichmentEntity e : all) {
            switch (e.getStatus()) {
                case "MATCHED" -> matched++;
                case "STALE" -> stale++;
                default -> miss++;
            }
            if (e.getEnrichedAt() != null && (lastEnriched == null || e.getEnrichedAt().isAfter(lastEnriched))) {
                lastEnriched = e.getEnrichedAt();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("matched", matched);
        out.put("miss", miss);
        out.put("stale", stale);
        out.put("localCache", cacheRepository.count());
        out.put("lastEnrichedAt", lastEnriched == null ? null : lastEnriched.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 153);
        out.put("euvdEnrichment", "lite");
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Map<String, Object> sum = summary(tenantId);
        List<String> gaps = new ArrayList<>();
        if (cacheRepository.count() == 0) {
            gaps.add("EUVD advisory cache empty — run Wave 136 pull-mapped or sync forceSeed");
        }
        if (intVal(sum.get("matched")) == 0) {
            gaps.add("No MATCHED enrichments — run sync or enrich on OPEN findings with CVE");
        }
        long openWithCve = countOpenFindingsWithCve(tenantId);
        if (openWithCve == 0) {
            gaps.add("No OPEN findings with CVE — sync forceSeed seeds a lab finding");
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("localCache", sum.get("localCache"));
        out.put("matched", sum.get("matched"));
        out.put("miss", sum.get("miss"));
        out.put("stale", sum.get("stale"));
        out.put("openFindingsWithCve", openWithCve);
        out.put("ready", gaps.isEmpty());
        out.put("gaps", gaps);
        out.put("wave", 153);
        out.put("euvdEnrichment", "lite");
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> byFinding(UUID tenantId, UUID findingId) {
        Optional<EuvdFindingEnrichmentEntity> e = tenantId == null
                ? enrichmentRepository.findByFindingId(findingId)
                : enrichmentRepository.findByTenantIdAndFindingId(tenantId, findingId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("findingId", findingId.toString());
        out.put("found", e.isPresent());
        e.ifPresent(en -> out.put("enrichment", enrichmentView(en)));
        out.put("euvdEnrichment", "lite");
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int cachePulled = 0;
        if (forceSeed && !dryRun) {
            cachePulled = ensureEuvdCache(tenantId, actor);
        }

        UUID labFindingId = null;
        int seeded = 0;
        if (forceSeed && !dryRun) {
            labFindingId = seedLabFinding(tenantId);
            seeded = 1;
        }

        Map<String, Object> enrichResult = Map.of("skipped", true);
        if (!dryRun) {
            Map<String, Object> enrichBody = new LinkedHashMap<>();
            if (labFindingId != null) {
                enrichBody.put("findingId", labFindingId.toString());
            }
            enrichBody.put("limit", 50);
            enrichBody.put("dryRun", false);
            enrichResult = enrich(enrichBody, tenantId, actor);
        }

        String mode = forceSeed ? "enrichment-forceSeed" : "enrichment-sync";
        if (!dryRun) {
            int matched = intVal(enrichResult.get("matched"));
            recordRun(tenantId, mode, false,
                    intVal(enrichResult.get("scanned")),
                    matched,
                    intVal(enrichResult.get("missed")),
                    "cache=" + cachePulled + "; seeded=" + seeded + "; matched=" + matched, actor);
            auditService.record("EUVD_FINDING_ENRICHMENT_SYNC", actor, "EuvdFindingEnrichment", null,
                    "matched=" + matched + " cache=" + cachePulled, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("cachePulled", cachePulled);
        out.put("labFindingSeeded", seeded);
        out.put("enrich", enrichResult);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("euvdEnrichment", "lite");
        out.put("cue", dryRun
                ? "Sync dry-run — set dryRun:false; forceSeed seeds cache + lab finding + enrich"
                : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> enrich(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        UUID findingId = parseUuid(body, "findingId");
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }

        List<FindingEntity> candidates = resolveFindings(tenantId, findingId, limit);
        List<Map<String, Object>> results = new ArrayList<>();
        int scanned = 0, matched = 0, missed = 0;

        for (FindingEntity f : candidates) {
            if (f.getCveId() == null || f.getCveId().isBlank()) continue;
            if (f.getStatus() != FindingStatus.OPEN) continue;
            scanned++;
            String cve = f.getCveId().toUpperCase(Locale.ROOT);
            Optional<EuvdAdvisoryCacheEntity> cacheHit = lookupCache(cve);
            String status;
            if (cacheHit.isEmpty()) {
                status = "MISS";
                missed++;
            } else if (isStale(cacheHit.get())) {
                status = "STALE";
                missed++;
            } else {
                status = "MATCHED";
                matched++;
            }

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("cve", cve);
            row.put("status", status);
            if (cacheHit.isPresent()) {
                EuvdAdvisoryCacheEntity c = cacheHit.get();
                row.put("euvdId", c.getVulnId());
                row.put("advisoryTitle", c.getTitle());
                row.put("severityCue", c.getSeverity());
            }
            results.add(row);

            if (!dryRun) {
                upsertEnrichment(tenantId, f, cve, cacheHit.orElse(null), status);
            }
            if (results.size() >= limit) break;
        }

        if (!dryRun && scanned > 0) {
            recordRun(tenantId, findingId != null ? "enrich-single" : "enrich-scan",
                    false, scanned, matched, missed, null, actor);
            auditService.record("EUVD_FINDING_ENRICH", actor, "EuvdFindingEnrichment", null,
                    "scanned=" + scanned + " matched=" + matched, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("scanned", scanned);
        out.put("matched", matched);
        out.put("missed", missed);
        out.put("items", results);
        out.put("euvdEnrichment", "lite");
        out.put("cue", dryRun
                ? "Enrich dry-run — set dryRun:false to persist enrichment links"
                : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> cacheResult = Map.of("skipped", true);
        if (!dryRun) {
            EuvdCatalogSyncService catalog = catalogSyncProvider.getIfAvailable();
            if (catalog != null) {
                Map<String, Object> pullBody = new LinkedHashMap<>();
                pullBody.put("dryRun", false);
                pullBody.put("forceSeed", forceSeed);
                pullBody.put("limit", 20);
                pullBody.put("bindApps", false);
                cacheResult = catalog.pullMapped(pullBody, tenantId, actor);
            }
        }

        Map<String, Object> enrichResult = dryRun
                ? Map.of("skipped", true)
                : enrich(Map.of("dryRun", false, "limit", 100), tenantId, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("cache", cacheResult);
        out.put("enrich", enrichResult);
        out.put("euvdEnrichment", "lite");
        out.put("cue", CUE);
        return out;
    }

    // --- internals ---

    private int ensureEuvdCache(UUID tenantId, String actor) {
        EuvdCatalogSyncService catalog = catalogSyncProvider.getIfAvailable();
        if (catalog == null) return 0;
        catalog.syncFeeds(Map.of("forceSeed", true, "dryRun", false, "limit", 10), tenantId, actor);
        catalog.syncAdvisories(Map.of("forceSeed", true, "dryRun", false, "limit", 20), tenantId, actor);
        Map<String, Object> pull = catalog.pullMapped(
                Map.of("dryRun", false, "forceSeed", true, "limit", 20, "bindApps", false),
                tenantId, actor);
        return pull.get("pulled") instanceof Number n ? n.intValue() : 0;
    }

    private UUID seedLabFinding(UUID tenantId) {
        for (FindingEntity f : findingRepository.findAll()) {
            if (LAB_FINGERPRINT.equals(f.getFingerprint())
                    && (tenantId == null || tenantId.equals(f.getTenantId()))) {
                return f.getId();
            }
        }

        ScanJobEntity job = new ScanJobEntity();
        job.setId(UUID.randomUUID());
        job.setTargetType(ScanTargetType.CODE);
        job.setTarget("pkg:maven/log4j-core");
        job.setStatus(ScanStatus.COMPLETED);
        job.setEnginesUsed("trivy,euvd-lab");
        job.setTenantId(tenantId);
        job.setCreatedAt(Instant.now());
        job.setFinishedAt(Instant.now());
        scanJobRepository.save(job);

        FindingEntity f = new FindingEntity();
        f.setId(UUID.randomUUID());
        f.setScanJob(job);
        f.setTenantId(tenantId);
        f.setTitle(LAB_CVE + " Log4Shell — EUVD lab finding");
        f.setDescription("Wave 153 lab finding for EUVD enrichment bridge");
        f.setSeverity(Severity.CRITICAL);
        f.setCategory(FindingCategory.SCA);
        f.setStatus(FindingStatus.OPEN);
        f.setCveId(LAB_CVE);
        f.setPackageName("log4j-core");
        f.setPackageVersion("2.14.1");
        f.setLocation("pom.xml");
        f.setFingerprint(LAB_FINGERPRINT);
        f.setRiskScore(95);
        f.setFirstSeen(Instant.now());
        f.setLastSeen(Instant.now());
        findingRepository.save(f);
        return f.getId();
    }

    private List<FindingEntity> resolveFindings(UUID tenantId, UUID findingId, int limit) {
        if (findingId != null) {
            return findingRepository.findById(findingId)
                    .filter(f -> tenantId == null || tenantId.equals(f.getTenantId()))
                    .map(List::of)
                    .orElse(List.of());
        }
        List<FindingEntity> all = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        List<FindingEntity> out = new ArrayList<>();
        for (FindingEntity f : all) {
            if (f.getCveId() != null && !f.getCveId().isBlank() && f.getStatus() == FindingStatus.OPEN) {
                out.add(f);
                if (out.size() >= limit) break;
            }
        }
        return out;
    }

    private long countOpenFindingsWithCve(UUID tenantId) {
        return resolveFindings(tenantId, null, 200).size();
    }

    private Optional<EuvdAdvisoryCacheEntity> lookupCache(String cve) {
        Optional<EuvdAdvisoryCacheEntity> hit = cacheRepository.findByAliasCveIgnoreCase(cve);
        if (hit.isPresent()) return hit;
        List<EuvdAdvisoryCacheEntity> rows = cacheRepository.findByAliasCve(cve);
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    private static boolean isStale(EuvdAdvisoryCacheEntity cache) {
        return cache.getExpiresAt() != null && cache.getExpiresAt().isBefore(Instant.now());
    }

    private EuvdFindingEnrichmentEntity upsertEnrichment(UUID tenantId, FindingEntity finding,
                                                         String cve, EuvdAdvisoryCacheEntity cache,
                                                         String status) {
        Instant now = Instant.now();
        EuvdFindingEnrichmentEntity e = (tenantId == null
                ? enrichmentRepository.findByFindingId(finding.getId())
                : enrichmentRepository.findByTenantIdAndFindingId(tenantId, finding.getId()))
                .orElseGet(EuvdFindingEnrichmentEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(now);
            e.setFindingId(finding.getId());
        }
        e.setTenantId(tenantId != null ? tenantId : finding.getTenantId());
        e.setCve(cve);
        e.setStatus(status);
        e.setEnrichedAt(now);
        if (cache != null && ("MATCHED".equals(status) || "STALE".equals(status))) {
            e.setEuvdId(cache.getVulnId());
            e.setAdvisoryTitle(cache.getTitle());
            e.setSeverityCue(cache.getSeverity());
            try {
                Map<String, Object> detail = new LinkedHashMap<>();
                detail.put("vulnId", cache.getVulnId());
                detail.put("aliasCve", cache.getAliasCve());
                detail.put("severity", cache.getSeverity());
                detail.put("title", cache.getTitle());
                detail.put("tags", cache.getTags());
                detail.put("feedVersion", cache.getFeedVersion());
                detail.put("source", cache.getSource());
                detail.put("fetchedAt", cache.getFetchedAt() == null ? null : cache.getFetchedAt().toString());
                detail.put("expiresAt", cache.getExpiresAt() == null ? null : cache.getExpiresAt().toString());
                detail.put("wave", 153);
                e.setDetailJson(mapper.writeValueAsString(detail));
            } catch (Exception ignored) {
            }
        } else {
            e.setEuvdId(null);
            e.setAdvisoryTitle(null);
            e.setSeverityCue(null);
            e.setDetailJson(null);
        }
        return enrichmentRepository.save(e);
    }

    private List<EuvdFindingEnrichmentEntity> enrichmentsFor(UUID tenantId) {
        return tenantId == null
                ? enrichmentRepository.findAllByOrderByEnrichedAtDesc()
                : enrichmentRepository.findByTenantIdOrderByEnrichedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int scanned, int matched, int missed, String detail, String actor) {
        EuvdFindingEnrichmentSyncRunEntity r = new EuvdFindingEnrichmentSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setScanned(scanned);
        r.setMatched(matched);
        r.setMissed(missed);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuvdFindingEnrichmentSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuvdFindingEnrichmentSyncRunEntity r : runs) {
            out.add(runView(r));
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static Map<String, Object> enrichmentView(EuvdFindingEnrichmentEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("findingId", e.getFindingId().toString());
        m.put("cve", e.getCve());
        m.put("euvdId", e.getEuvdId());
        m.put("advisoryTitle", e.getAdvisoryTitle());
        m.put("severityCue", e.getSeverityCue());
        m.put("status", e.getStatus());
        m.put("enrichedAt", e.getEnrichedAt() == null ? null : e.getEnrichedAt().toString());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private static Map<String, Object> runView(EuvdFindingEnrichmentSyncRunEntity r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.getId().toString());
        m.put("mode", r.getMode());
        m.put("dryRun", r.isDryRun());
        m.put("scanned", r.getScanned());
        m.put("matched", r.getMatched());
        m.put("missed", r.getMissed());
        m.put("detail", r.getDetail());
        m.put("actor", r.getActor());
        m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
        return m;
    }

    private static UUID parseUuid(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        if (s.isBlank()) return null;
        return UUID.fromString(s);
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        return "true".equalsIgnoreCase(String.valueOf(v).trim())
                || "1".equals(String.valueOf(v).trim());
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
