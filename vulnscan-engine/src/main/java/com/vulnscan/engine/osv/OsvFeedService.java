package com.vulnscan.engine.osv;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.OsvAdvisoryCacheEntity;
import com.vulnscan.core.entity.OsvQueryCacheEntity;
import com.vulnscan.core.repository.OsvAdvisoryCacheRepository;
import com.vulnscan.core.repository.OsvQueryCacheRepository;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 76 — OSV.dev batch query cache / feed ops (Dependency-Track peer lite).
 */
@Service
public class OsvFeedService {

    private final OsvClient osvClient;
    private final OsvQueryCacheRepository queryCacheRepository;
    private final OsvAdvisoryCacheRepository advisoryCacheRepository;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public OsvFeedService(OsvClient osvClient,
                          OsvQueryCacheRepository queryCacheRepository,
                          OsvAdvisoryCacheRepository advisoryCacheRepository,
                          VulnScanProperties properties) {
        this.osvClient = osvClient;
        this.queryCacheRepository = queryCacheRepository;
        this.advisoryCacheRepository = advisoryCacheRepository;
        this.properties = properties;
    }

    public Map<String, Object> query(Map<String, Object> body, UUID tenantId) {
        OsvClient.PkgRef ref = refFromBody(body);
        Map<String, Object> batch = osvClient.queryBatch(List.of(ref), tenantId, true);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ecosystem", ref.ecosystem());
        out.put("package", ref.name());
        out.put("version", ref.version());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) batch.get("results");
        if (results != null && !results.isEmpty()) {
            out.putAll(results.get(0));
        }
        out.put("cacheHits", batch.get("cacheHits"));
        out.put("cacheMisses", batch.get("cacheMisses"));
        out.put("liveFetched", batch.get("liveFetched"));
        out.put("findingCount", batch.get("findingCount"));
        out.put("airGap", properties.isAirGap());
        out.put("cue", "OSV.dev /v1/query via local cache (Wave 76)");
        return out;
    }

    public Map<String, Object> queryBatch(Map<String, Object> body, UUID tenantId) {
        List<OsvClient.PkgRef> refs = new ArrayList<>();
        Object queries = body == null ? null : body.get("queries");
        if (queries instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> m) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> mm = (Map<String, Object>) m;
                    refs.add(refFromBody(mm));
                }
            }
        }
        Map<String, Object> batch = osvClient.queryBatch(refs, tenantId, false);
        batch.put("cue", "OSV.dev /v1/querybatch + local cache (Wave 76)");
        batch.remove("findings");
        return batch;
    }

    public Map<String, Object> getVuln(String vulnId) {
        Optional<Map<String, Object>> adv = osvClient.getAdvisory(vulnId);
        Map<String, Object> out = new LinkedHashMap<>();
        if (adv.isEmpty()) {
            out.put("found", false);
            out.put("vulnId", vulnId);
            out.put("airGap", properties.isAirGap());
            out.put("cue", "Advisory miss — seed cache or disable air-gap");
            return out;
        }
        out.put("found", true);
        out.putAll(adv.get());
        out.put("cue", "OSV.dev /v1/vulns/{id} via advisory cache (Wave 76)");
        return out;
    }

    public Map<String, Object> listCache(int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<OsvQueryCacheEntity> rows = queryCacheRepository.findAllByOrderByUpdatedAtDescQueriedAtDesc();
        List<Map<String, Object>> items = new ArrayList<>();
        for (OsvQueryCacheEntity e : rows) {
            if (items.size() >= lim) break;
            items.add(queryRowView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("total", rows.size());
        out.put("items", items);
        out.put("cue", "OSV package query cache");
        return out;
    }

    public Map<String, Object> summary() {
        Instant now = Instant.now();
        long total = queryCacheRepository.count();
        long fresh = queryCacheRepository.countByExpiresAtAfter(now);
        long withVulns = queryCacheRepository.countByVulnCountGreaterThan(0);
        long advisories = advisoryCacheRepository.count();
        long advisoriesFresh = advisoryCacheRepository.countByExpiresAtAfter(now);
        long hits = 0;
        long vulnSum = 0;
        for (OsvQueryCacheEntity e : queryCacheRepository.findAll()) {
            hits += e.getHitCount();
            vulnSum += e.getVulnCount();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("queryEntries", total);
        out.put("queryFresh", fresh);
        out.put("queryExpired", Math.max(0, total - fresh));
        out.put("packagesWithVulns", withVulns);
        out.put("totalVulnsCached", vulnSum);
        out.put("totalHits", hits);
        out.put("advisories", advisories);
        out.put("advisoriesFresh", advisoriesFresh);
        out.put("airGap", properties.isAirGap());
        out.put("cue", "OSV feed cache summary (Dependency-Track peer lite)");
        return out;
    }

    public Map<String, Object> warmup(Map<String, Object> body, UUID tenantId) {
        List<OsvClient.PkgRef> refs = new ArrayList<>();
        Object packages = body == null ? null : body.get("packages");
        if (packages instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> m) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> mm = (Map<String, Object>) m;
                    refs.add(refFromBody(mm));
                }
            }
        }
        if (refs.isEmpty()) {
            // sensible defaults for lab / air-gap demos
            refs.add(new OsvClient.PkgRef("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"));
            refs.add(new OsvClient.PkgRef("npm", "lodash", "4.17.20"));
            refs.add(new OsvClient.PkgRef("PyPI", "django", "2.2.0"));
        }
        Map<String, Object> batch = osvClient.queryBatch(refs, tenantId, false);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("warmed", batch.get("count"));
        out.put("cacheHits", batch.get("cacheHits"));
        out.put("cacheMisses", batch.get("cacheMisses"));
        out.put("liveFetched", batch.get("liveFetched"));
        out.put("results", batch.get("results"));
        out.put("airGap", properties.isAirGap());
        out.put("cue", "Warmup pulls OSV querybatch into local cache");
        return out;
    }

    @Transactional
    public Map<String, Object> purge(boolean expiredOnly) {
        Instant now = Instant.now();
        int queries = 0;
        int advisories = 0;
        if (expiredOnly) {
            List<OsvQueryCacheEntity> q = queryCacheRepository.findByExpiresAtBefore(now);
            queries = q.size();
            queryCacheRepository.deleteAll(q);
            List<OsvAdvisoryCacheEntity> a = advisoryCacheRepository.findByExpiresAtBefore(now);
            advisories = a.size();
            advisoryCacheRepository.deleteAll(a);
        } else {
            queries = (int) queryCacheRepository.count();
            advisories = (int) advisoryCacheRepository.count();
            queryCacheRepository.deleteAll();
            advisoryCacheRepository.deleteAll();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("purgedQueries", queries);
        out.put("purgedAdvisories", advisories);
        out.put("expiredOnly", expiredOnly);
        out.put("cue", "OSV cache purge");
        return out;
    }

    @Transactional
    public Map<String, Object> seed(Map<String, Object> body, UUID tenantId) {
        List<Map<String, Object>> seeded = new ArrayList<>();
        Object packages = body == null ? null : body.get("packages");
        if (packages instanceof List<?> list && !list.isEmpty()) {
            for (Object item : list) {
                if (!(item instanceof Map<?, ?> m)) continue;
                @SuppressWarnings("unchecked")
                Map<String, Object> mm = (Map<String, Object>) m;
                OsvClient.PkgRef ref = refFromBody(mm);
                String vulnsJson = stringifyVulns(mm.get("vulns"));
                int count = countVulns(vulnsJson);
                OsvQueryCacheEntity saved = osvClient.upsertCache(tenantId, ref, vulnsJson, count, "SEED");
                seedAdvisoriesFromJson(vulnsJson, ref);
                seeded.add(queryRowView(saved));
            }
        } else {
            seeded.add(seedBuiltin(tenantId,
                    new OsvClient.PkgRef("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
                    """
                    [{"id":"GHSA-jfh8-c2jp-5v3q","summary":"Remote code execution in Log4j","database_specific":{"severity":"CRITICAL"},"aliases":["CVE-2021-44228"]}]
                    """));
            seeded.add(seedBuiltin(tenantId,
                    new OsvClient.PkgRef("npm", "lodash", "4.17.20"),
                    """
                    [{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash","database_specific":{"severity":"HIGH"},"aliases":["CVE-2021-23337"]}]
                    """));
            seeded.add(seedBuiltin(tenantId,
                    new OsvClient.PkgRef("PyPI", "django", "2.2.0"),
                    """
                    [{"id":"GHSA-f8v5-jg3q-27h2","summary":"Django SQL injection","database_specific":{"severity":"HIGH"},"aliases":["CVE-2019-14234"]}]
                    """));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("seeded", seeded.size());
        out.put("items", seeded);
        out.put("cue", "Offline OSV seed for air-gap / lab (Wave 76)");
        return out;
    }

    private Map<String, Object> seedBuiltin(UUID tenantId, OsvClient.PkgRef ref, String vulnsJson) {
        OsvQueryCacheEntity saved = osvClient.upsertCache(tenantId, ref, vulnsJson.trim(), countVulns(vulnsJson), "SEED");
        seedAdvisoriesFromJson(vulnsJson, ref);
        return queryRowView(saved);
    }

    private void seedAdvisoriesFromJson(String vulnsJson, OsvClient.PkgRef ref) {
        if (vulnsJson == null || vulnsJson.isBlank()) return;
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
                String summary = v.path("summary").asText("");
                if (summary.length() > 1000) summary = summary.substring(0, 1000);
                e.setSummary(summary);
                e.setSeverity(v.path("database_specific").path("severity").asText("HIGH"));
                e.setAliasesJson(v.path("aliases").isArray()
                        ? mapper.writeValueAsString(v.path("aliases")) : "[]");
                e.setPackageName(ref.name());
                e.setEcosystem(ref.ecosystem());
                e.setRawJson(v.toString().length() > 16000
                        ? v.toString().substring(0, 16000) : v.toString());
                e.setFetchedAt(Instant.now());
                e.setExpiresAt(Instant.now().plusSeconds(86400));
                e.setCreatedAt(Instant.now());
                e.setUpdatedAt(Instant.now());
                advisoryCacheRepository.save(e);
            }
        } catch (Exception ignored) {
        }
    }

    private OsvClient.PkgRef refFromBody(Map<String, Object> body) {
        if (body == null) {
            return new OsvClient.PkgRef("Maven", "unknown", "0");
        }
        String ecosystem = str(body.get("ecosystem"), null);
        String name = str(body.get("package"), str(body.get("name"), str(body.get("packageName"), "")));
        String version = str(body.get("version"), str(body.get("packageVersion"), "0"));
        Object pkgObj = body.get("package");
        if (pkgObj instanceof Map<?, ?> pm) {
            name = str(pm.get("name"), name);
            if (ecosystem == null) ecosystem = str(pm.get("ecosystem"), null);
        }
        if (ecosystem == null || ecosystem.isBlank()) {
            // allow "Maven:group:artifact" or plain name via parseRef
            return OsvClient.parseRef(name.contains(":") && !name.contains("/") ? name : name, version);
        }
        return new OsvClient.PkgRef(ecosystem, name, version);
    }

    private Map<String, Object> queryRowView(OsvQueryCacheEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("ecosystem", e.getEcosystem());
        m.put("package", e.getPackageName());
        m.put("version", e.getPackageVersion());
        m.put("vulnCount", e.getVulnCount());
        m.put("hitCount", e.getHitCount());
        m.put("source", e.getSource());
        m.put("cacheKey", e.getCacheKey());
        m.put("queriedAt", e.getQueriedAt() == null ? null : e.getQueriedAt().toString());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        return m;
    }

    private String stringifyVulns(Object vulns) {
        if (vulns == null) return "[]";
        if (vulns instanceof String s) return s.isBlank() ? "[]" : s;
        try {
            return mapper.writeValueAsString(vulns);
        } catch (Exception e) {
            return "[]";
        }
    }

    private int countVulns(String json) {
        try {
            JsonNode n = mapper.readTree(json == null ? "[]" : json);
            return n.isArray() ? n.size() : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    private static String str(Object o, String def) {
        if (o == null) return def;
        String s = String.valueOf(o).trim();
        return s.isEmpty() || "null".equals(s) ? def : s;
    }
}
