package com.vulnscan.engine.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.OsvAdvisoryCacheEntity;
import com.vulnscan.core.entity.OsvQueryCacheEntity;
import com.vulnscan.core.repository.OsvAdvisoryCacheRepository;
import com.vulnscan.core.repository.OsvQueryCacheRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.external.EuvdCatalogSyncService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * OSV.dev client with Wave 76 package query cache + querybatch.
 * Cache enables air-gap re-use and Dependency-Track-style feed locality.
 */
@Component
public class OsvClient {

    private static final Logger log = LoggerFactory.getLogger(OsvClient.class);
    private static final Duration DEFAULT_TTL = Duration.ofHours(24);
    private static final String OSV_QUERY = "https://api.osv.dev/v1/query";
    private static final String OSV_BATCH = "https://api.osv.dev/v1/querybatch";
    private static final String OSV_VULN = "https://api.osv.dev/v1/vulns/";

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final VulnScanProperties properties;
    private final OsvQueryCacheRepository queryCacheRepository;
    private final OsvAdvisoryCacheRepository advisoryCacheRepository;
    private final EuvdCatalogSyncService euvdCatalogSync;

    public OsvClient(VulnScanProperties properties) {
        this(properties, null, null, null);
    }

    @Autowired
    public OsvClient(VulnScanProperties properties,
                     @Autowired(required = false) OsvQueryCacheRepository queryCacheRepository,
                     @Autowired(required = false) OsvAdvisoryCacheRepository advisoryCacheRepository,
                     @Autowired(required = false) EuvdCatalogSyncService euvdCatalogSync) {
        this.properties = properties;
        this.queryCacheRepository = queryCacheRepository;
        this.advisoryCacheRepository = advisoryCacheRepository;
        this.euvdCatalogSync = euvdCatalogSync;
    }

    public List<FindingDraft> queryComponents(Map<String, String> components) {
        List<PkgRef> refs = new ArrayList<>();
        if (components != null) {
            for (Map.Entry<String, String> e : components.entrySet()) {
                if (e.getKey() == null || e.getKey().isBlank() || e.getValue() == null) continue;
                refs.add(parseRef(e.getKey(), e.getValue()));
            }
        }
        Map<String, Object> batch = queryBatch(refs, null, true);
        @SuppressWarnings("unchecked")
        List<FindingDraft> findings = (List<FindingDraft>) batch.get("findings");
        return findings == null ? List.of() : findings;
    }

    /**
     * Batch query with cache. Returns results + findings + cache stats.
     */
    public Map<String, Object> queryBatch(List<PkgRef> refs, UUID tenantId, boolean materializeFindings) {
        List<PkgRef> limited = new ArrayList<>();
        if (refs != null) {
            for (PkgRef r : refs) {
                if (r == null || r.name() == null || r.name().isBlank()) continue;
                limited.add(r);
                if (limited.size() >= 100) break;
            }
        }

        int cacheHits = 0;
        int cacheMisses = 0;
        int liveFetched = 0;
        List<Map<String, Object>> results = new ArrayList<>();
        List<FindingDraft> findings = new ArrayList<>();
        List<PkgRef> misses = new ArrayList<>();

        Instant now = Instant.now();
        for (PkgRef ref : limited) {
            Optional<OsvQueryCacheEntity> cached = findCache(tenantId, ref);
            if (cached.isPresent() && cached.get().getExpiresAt() != null
                    && cached.get().getExpiresAt().isAfter(now)) {
                OsvQueryCacheEntity row = cached.get();
                row.setHitCount(row.getHitCount() + 1);
                row.setUpdatedAt(now);
                if (queryCacheRepository != null) queryCacheRepository.save(row);
                cacheHits++;
                Map<String, Object> view = cacheView(row, true);
                results.add(view);
                if (materializeFindings) {
                    findings.addAll(parseVulnsJson(row.getVulnsJson(), ref.name(), ref.version(), ref.ecosystem()));
                }
            } else {
                misses.add(ref);
                cacheMisses++;
            }
        }

        if (!misses.isEmpty() && !properties.isAirGap()) {
            try {
                List<Map<String, Object>> live = fetchBatchLive(misses);
                liveFetched = live.size();
                for (int i = 0; i < misses.size() && i < live.size(); i++) {
                    PkgRef ref = misses.get(i);
                    Map<String, Object> liveRow = live.get(i);
                    String vulnsJson = String.valueOf(liveRow.getOrDefault("vulnsJson", "[]"));
                    int count = liveRow.get("vulnCount") instanceof Number n ? n.intValue() : 0;
                    OsvQueryCacheEntity saved = upsertCache(tenantId, ref, vulnsJson, count, "LIVE");
                    Map<String, Object> view = cacheView(saved, false);
                    results.add(view);
                    if (materializeFindings) {
                        findings.addAll(parseVulnsJson(vulnsJson, ref.name(), ref.version(), ref.ecosystem()));
                    }
                    indexAdvisories(vulnsJson, ref);
                }
            } catch (Exception ex) {
                log.debug("OSV querybatch failed: {}", ex.getMessage());
                for (PkgRef ref : misses) {
                    Map<String, Object> err = new LinkedHashMap<>();
                    err.put("ecosystem", ref.ecosystem());
                    err.put("package", ref.name());
                    err.put("version", ref.version());
                    err.put("cacheHit", false);
                    err.put("error", ex.getMessage());
                    err.put("vulns", List.of());
                    results.add(err);
                }
            }
        } else if (!misses.isEmpty() && properties.isAirGap()) {
            for (PkgRef ref : misses) {
                Map<String, Object> miss = new LinkedHashMap<>();
                miss.put("ecosystem", ref.ecosystem());
                miss.put("package", ref.name());
                miss.put("version", ref.version());
                miss.put("cacheHit", false);
                miss.put("airGap", true);
                miss.put("vulns", List.of());
                miss.put("cue", "Air-gap miss — seed or warmup cache offline");
                results.add(miss);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", results.size());
        out.put("cacheHits", cacheHits);
        out.put("cacheMisses", cacheMisses);
        out.put("liveFetched", liveFetched);
        out.put("results", results);
        out.put("findings", findings);
        out.put("findingCount", findings.size());
        out.put("airGap", properties.isAirGap());
        out.put("cue", "OSV.dev querybatch + local cache (Wave 76)");
        return out;
    }

    public Optional<Map<String, Object>> getAdvisory(String vulnId) {
        if (vulnId == null || vulnId.isBlank()) return Optional.empty();
        Instant now = Instant.now();
        if (advisoryCacheRepository != null) {
            Optional<OsvAdvisoryCacheEntity> cached = advisoryCacheRepository.findByVulnId(vulnId.trim());
            if (cached.isPresent() && cached.get().getExpiresAt().isAfter(now)) {
                return Optional.of(advisoryView(cached.get(), true));
            }
        }
        if (properties.isAirGap()) return Optional.empty();
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(OSV_VULN + vulnId.trim()))
                    .timeout(Duration.ofSeconds(10))
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) return Optional.empty();
            OsvAdvisoryCacheEntity saved = upsertAdvisory(resp.body());
            return Optional.of(advisoryView(saved, false));
        } catch (Exception e) {
            log.debug("OSV vuln fetch failed for {}: {}", vulnId, e.getMessage());
            return Optional.empty();
        }
    }

    public OsvQueryCacheEntity upsertCache(UUID tenantId, PkgRef ref, String vulnsJson,
                                           int vulnCount, String source) {
        if (queryCacheRepository == null) {
            OsvQueryCacheEntity e = new OsvQueryCacheEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(tenantId);
            e.setEcosystem(ref.ecosystem());
            e.setPackageName(ref.name());
            e.setPackageVersion(ref.version());
            e.setCacheKey(cacheKey(ref));
            e.setVulnsJson(vulnsJson);
            e.setVulnCount(vulnCount);
            e.setSource(source);
            e.setQueriedAt(Instant.now());
            e.setExpiresAt(Instant.now().plus(DEFAULT_TTL));
            e.setCreatedAt(Instant.now());
            e.setUpdatedAt(Instant.now());
            return e;
        }
        String key = cacheKey(ref);
        OsvQueryCacheEntity e = findCache(tenantId, ref).orElseGet(OsvQueryCacheEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setHitCount(0);
            e.setCacheKey(key);
        }
        e.setTenantId(tenantId);
        e.setEcosystem(ref.ecosystem());
        e.setPackageName(ref.name());
        e.setPackageVersion(ref.version());
        e.setVulnsJson(vulnsJson == null ? "[]" : vulnsJson);
        e.setVulnCount(vulnCount);
        e.setSource(source == null ? "LIVE" : source);
        e.setQueriedAt(Instant.now());
        e.setExpiresAt(Instant.now().plus(DEFAULT_TTL));
        e.setUpdatedAt(Instant.now());
        return queryCacheRepository.save(e);
    }

    private List<Map<String, Object>> fetchBatchLive(List<PkgRef> misses) throws Exception {
        ObjectNode root = mapper.createObjectNode();
        ArrayNode queries = root.putArray("queries");
        for (PkgRef ref : misses) {
            ObjectNode q = queries.addObject();
            ObjectNode pkg = q.putObject("package");
            pkg.put("name", ref.name());
            pkg.put("ecosystem", ref.ecosystem());
            q.put("version", ref.version());
        }
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(OSV_BATCH))
                .timeout(Duration.ofSeconds(30))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(root)))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        List<Map<String, Object>> out = new ArrayList<>();
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            // fallback: individual query
            for (PkgRef ref : misses) {
                out.add(fetchSingleLive(ref));
            }
            return out;
        }
        JsonNode body = mapper.readTree(resp.body());
        JsonNode results = body.path("results");
        for (int i = 0; i < misses.size(); i++) {
            PkgRef ref = misses.get(i);
            JsonNode r = results.isArray() && i < results.size() ? results.get(i) : mapper.createObjectNode();
            // querybatch returns abbreviated vulns — hydrate via full query for cache quality
            Map<String, Object> full = fetchSingleLive(ref);
            if (full.get("vulnCount") instanceof Number n && n.intValue() == 0
                    && r.path("vulns").isArray() && !r.path("vulns").isEmpty()) {
                // keep abbreviated if full query empty
                String abbreviated = mapper.writeValueAsString(r.path("vulns"));
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("vulnsJson", abbreviated);
                row.put("vulnCount", r.path("vulns").size());
                out.add(row);
            } else {
                out.add(full);
            }
        }
        return out;
    }

    private Map<String, Object> fetchSingleLive(PkgRef ref) throws Exception {
        ObjectNode q = mapper.createObjectNode();
        ObjectNode pkg = q.putObject("package");
        pkg.put("name", ref.name());
        pkg.put("ecosystem", ref.ecosystem());
        q.put("version", ref.version());
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(OSV_QUERY))
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(q)))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        Map<String, Object> row = new LinkedHashMap<>();
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            row.put("vulnsJson", "[]");
            row.put("vulnCount", 0);
            return row;
        }
        JsonNode root = mapper.readTree(resp.body());
        JsonNode vulns = root.path("vulns");
        String json = vulns.isArray() ? mapper.writeValueAsString(vulns) : "[]";
        row.put("vulnsJson", json);
        row.put("vulnCount", vulns.isArray() ? vulns.size() : 0);
        return row;
    }

    private void indexAdvisories(String vulnsJson, PkgRef ref) {
        if (advisoryCacheRepository == null || vulnsJson == null || vulnsJson.isBlank()) return;
        try {
            JsonNode arr = mapper.readTree(vulnsJson);
            if (!arr.isArray()) return;
            for (JsonNode v : arr) {
                String id = v.path("id").asText(null);
                if (id == null || id.isBlank()) continue;
                if (advisoryCacheRepository.findByVulnId(id).isPresent()) continue;
                OsvAdvisoryCacheEntity e = new OsvAdvisoryCacheEntity();
                e.setId(UUID.randomUUID());
                e.setVulnId(id);
                String summary = v.path("summary").asText(v.path("details").asText(""));
                if (summary.length() > 1000) summary = summary.substring(0, 1000);
                e.setSummary(summary);
                e.setSeverity(extractSeverity(v));
                e.setAliasesJson(v.path("aliases").isArray()
                        ? mapper.writeValueAsString(v.path("aliases")) : "[]");
                e.setPackageName(ref.name());
                e.setEcosystem(ref.ecosystem());
                e.setRawJson(v.toString().length() > 16000
                        ? v.toString().substring(0, 16000) : v.toString());
                e.setFetchedAt(Instant.now());
                e.setExpiresAt(Instant.now().plus(DEFAULT_TTL));
                e.setCreatedAt(Instant.now());
                e.setUpdatedAt(Instant.now());
                advisoryCacheRepository.save(e);
            }
        } catch (Exception ignored) {
        }
    }

    private OsvAdvisoryCacheEntity upsertAdvisory(String rawJson) throws Exception {
        JsonNode v = mapper.readTree(rawJson);
        String id = v.path("id").asText();
        OsvAdvisoryCacheEntity e = advisoryCacheRepository == null
                ? new OsvAdvisoryCacheEntity()
                : advisoryCacheRepository.findByVulnId(id).orElseGet(OsvAdvisoryCacheEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setVulnId(id);
        }
        String summary = v.path("summary").asText(v.path("details").asText(""));
        if (summary.length() > 1000) summary = summary.substring(0, 1000);
        e.setSummary(summary);
        e.setSeverity(extractSeverity(v));
        e.setAliasesJson(v.path("aliases").isArray()
                ? mapper.writeValueAsString(v.path("aliases")) : "[]");
        e.setRawJson(rawJson.length() > 16000 ? rawJson.substring(0, 16000) : rawJson);
        e.setFetchedAt(Instant.now());
        e.setExpiresAt(Instant.now().plus(DEFAULT_TTL));
        e.setUpdatedAt(Instant.now());
        return advisoryCacheRepository == null ? e : advisoryCacheRepository.save(e);
    }

    private Optional<OsvQueryCacheEntity> findCache(UUID tenantId, PkgRef ref) {
        if (queryCacheRepository == null) return Optional.empty();
        String key = cacheKey(ref);
        if (tenantId != null) {
            Optional<OsvQueryCacheEntity> t = queryCacheRepository.findByTenantIdAndCacheKey(tenantId, key);
            if (t.isPresent()) return t;
        }
        return queryCacheRepository.findByCacheKey(key);
    }

    private Map<String, Object> cacheView(OsvQueryCacheEntity e, boolean hit) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("ecosystem", e.getEcosystem());
        m.put("package", e.getPackageName());
        m.put("version", e.getPackageVersion());
        m.put("vulnCount", e.getVulnCount());
        m.put("hitCount", e.getHitCount());
        m.put("source", e.getSource());
        m.put("cacheHit", hit);
        m.put("cacheKey", e.getCacheKey());
        m.put("queriedAt", e.getQueriedAt() == null ? null : e.getQueriedAt().toString());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        try {
            m.put("vulns", e.getVulnsJson() == null || e.getVulnsJson().isBlank()
                    ? List.of() : mapper.readValue(e.getVulnsJson(), List.class));
        } catch (Exception ex) {
            m.put("vulns", List.of());
        }
        return m;
    }

    private Map<String, Object> advisoryView(OsvAdvisoryCacheEntity e, boolean hit) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("vulnId", e.getVulnId());
        m.put("summary", e.getSummary());
        m.put("severity", e.getSeverity());
        m.put("packageName", e.getPackageName());
        m.put("ecosystem", e.getEcosystem());
        m.put("cacheHit", hit);
        m.put("fetchedAt", e.getFetchedAt() == null ? null : e.getFetchedAt().toString());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        try {
            m.put("aliases", e.getAliasesJson() == null ? List.of()
                    : mapper.readValue(e.getAliasesJson(), List.class));
        } catch (Exception ex) {
            m.put("aliases", List.of());
        }
        return m;
    }

    private List<FindingDraft> parseVulnsJson(String json, String pkg, String version, String ecosystem) {
        List<FindingDraft> out = new ArrayList<>();
        if (json == null || json.isBlank()) return out;
        try {
            JsonNode vulns = mapper.readTree(json);
            if (!vulns.isArray()) return out;
            for (JsonNode v : vulns) {
                String id = v.path("id").asText();
                if (id == null || id.isBlank()) continue;
                String summary = v.path("summary").asText(v.path("details").asText("OSV vulnerability"));
                String cveId = id.startsWith("CVE-") ? id : firstCveAlias(v);
                String remediation = "Review OSV advisory " + id + " and upgrade when a fixed version exists.";
                if (euvdCatalogSync != null && cveId != null) {
                    String euvdCue = euvdCatalogSync.aliasCueForCve(cveId);
                    if (euvdCue != null) remediation = remediation + " · " + euvdCue;
                }
                out.add(new FindingDraft()
                        .setTitle(id + " in " + pkg)
                        .setDescription(summary.length() > 500 ? summary.substring(0, 500) + "…" : summary)
                        .setSeverity(mapSeverity(extractSeverity(v)))
                        .setCategory(FindingCategory.SCA)
                        .setCveId(cveId)
                        .setPackageName(pkg)
                        .setPackageVersion(version)
                        .setEcosystem(ecosystem)
                        .setLocation(pkg + "@" + version)
                        .setRemediation(remediation)
                        .setEngineUsed("osv.dev")
                        .setRawTool("osv")
                        .setFingerprint("osv|" + id + "|" + pkg + "|" + version));
            }
        } catch (Exception e) {
            log.debug("Failed to parse cached OSV vulns: {}", e.getMessage());
        }
        return out;
    }

    private static String firstCveAlias(JsonNode v) {
        JsonNode aliases = v.path("aliases");
        if (!aliases.isArray()) return null;
        for (JsonNode a : aliases) {
            String s = a.asText("");
            if (s.startsWith("CVE-")) return s;
        }
        return null;
    }

    private static String extractSeverity(JsonNode v) {
        JsonNode db = v.path("database_specific").path("severity");
        if (!db.isMissingNode() && !db.asText("").isBlank()) return db.asText().toUpperCase(Locale.ROOT);
        JsonNode sev = v.path("severity");
        if (sev.isArray() && !sev.isEmpty()) {
            return sev.get(0).path("type").asText("HIGH");
        }
        return "HIGH";
    }

    private static Severity mapSeverity(String s) {
        if (s == null) return Severity.HIGH;
        String u = s.toUpperCase(Locale.ROOT);
        if (u.contains("CRIT")) return Severity.CRITICAL;
        if (u.contains("HIGH")) return Severity.HIGH;
        if (u.contains("MED")) return Severity.MEDIUM;
        if (u.contains("LOW")) return Severity.LOW;
        return Severity.HIGH;
    }

    public static PkgRef parseRef(String rawName, String version) {
        String name = rawName == null ? "" : rawName.trim();
        String eco = "Maven";
        if (name.contains(":")) {
            String[] parts = name.split(":", 2);
            String maybeEco = parts[0].trim();
            if (isEcosystem(maybeEco)) {
                eco = normalizeEco(maybeEco);
                name = parts[1].trim();
            }
        }
        return new PkgRef(eco, name, version == null ? "" : version.trim());
    }

    private static boolean isEcosystem(String s) {
        String u = s.toLowerCase(Locale.ROOT);
        return u.equals("maven") || u.equals("npm") || u.equals("pypi") || u.equals("go")
                || u.equals("crates.io") || u.equals("cargo") || u.equals("nuget")
                || u.equals("rubygems") || u.equals("packagist") || u.equals("hex")
                || u.equals("github actions") || u.equals("linux");
    }

    private static String normalizeEco(String s) {
        String u = s.trim();
        if (u.equalsIgnoreCase("cargo")) return "crates.io";
        if (u.equalsIgnoreCase("go")) return "Go";
        if (u.equalsIgnoreCase("pypi")) return "PyPI";
        if (u.equalsIgnoreCase("npm")) return "npm";
        if (u.equalsIgnoreCase("maven")) return "Maven";
        if (u.equalsIgnoreCase("nuget")) return "NuGet";
        return u;
    }

    public static String cacheKey(PkgRef ref) {
        return (ref.ecosystem() + "|" + ref.name() + "|" + ref.version()).toLowerCase(Locale.ROOT);
    }

    public record PkgRef(String ecosystem, String name, String version) {}
}
