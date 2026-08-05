package com.vulnscan.engine.correlate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ThreatIntelCacheEntity;
import com.vulnscan.core.repository.ThreatIntelCacheRepository;
import com.vulnscan.engine.config.VulnScanProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Live CISA KEV + FIRST EPSS enrichment (falls back to embedded KEV when air-gapped / offline).
 * Wave 105 — also consults pull-mapped {@code threat_intel_cache} when present.
 */
@Service
public class ThreatIntelService {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelService.class);
    private static final String KEV_URL =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

    private final VulnScanProperties properties;
    private final ThreatIntelCacheRepository cacheRepository;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
    private final Set<String> kevIds = ConcurrentHashMap.newKeySet();
    private final Map<String, Double> epssScores = new ConcurrentHashMap<>();

    public ThreatIntelService(VulnScanProperties properties) {
        this(properties, null);
    }

    @Autowired
    public ThreatIntelService(VulnScanProperties properties,
                              @Autowired(required = false) ThreatIntelCacheRepository cacheRepository) {
        this.properties = properties;
        this.cacheRepository = cacheRepository;
        kevIds.addAll(KevCatalog.embedded());
    }

    @PostConstruct
    public void init() {
        refresh();
    }

    @Scheduled(fixedDelayString = "${vulnscan.threat-intel.refresh-ms:21600000}")
    public void refresh() {
        if (properties.isAirGap()) {
            return;
        }
        refreshKev();
    }

    public boolean isKev(String cveId) {
        if (cveId == null) return false;
        String id = cveId.trim().toUpperCase();
        if (kevIds.contains(id)) return true;
        return cacheRow(id).map(ThreatIntelCacheEntity::isKev).orElse(false);
    }

    public Double epss(String cveId) {
        if (cveId == null) return null;
        String id = cveId.trim().toUpperCase();
        Double cached = epssScores.get(id);
        if (cached != null) return cached;
        Optional<ThreatIntelCacheEntity> row = cacheRow(id);
        if (row.isPresent() && row.get().getEpss() != null) {
            epssScores.put(id, row.get().getEpss());
            return row.get().getEpss();
        }
        if (properties.isAirGap()) return null;
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.first.org/data/v1/epss?cve=" + id))
                    .timeout(Duration.ofSeconds(8))
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                JsonNode data = mapper.readTree(resp.body()).path("data");
                if (data.isArray() && !data.isEmpty()) {
                    double score = data.get(0).path("epss").asDouble(Double.NaN);
                    if (!Double.isNaN(score)) {
                        epssScores.put(id, score);
                        return score;
                    }
                }
            }
        } catch (Exception e) {
            log.debug("EPSS lookup failed for {}: {}", id, e.getMessage());
        }
        return null;
    }

    private void refreshKev() {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(KEV_URL))
                    .timeout(Duration.ofSeconds(30))
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) return;
            JsonNode vulns = mapper.readTree(resp.body()).path("vulnerabilities");
            if (!vulns.isArray()) return;
            Set<String> next = ConcurrentHashMap.newKeySet();
            for (JsonNode v : vulns) {
                String cve = v.path("cveID").asText(null);
                if (cve != null) next.add(cve.trim().toUpperCase());
            }
            if (!next.isEmpty()) {
                kevIds.clear();
                kevIds.addAll(next);
                log.info("Loaded {} CISA KEV entries", kevIds.size());
            }
        } catch (Exception e) {
            log.warn("KEV refresh failed, using embedded catalog: {}", e.getMessage());
        }
    }

    private Optional<ThreatIntelCacheEntity> cacheRow(String cveId) {
        if (cacheRepository == null) return Optional.empty();
        try {
            Optional<ThreatIntelCacheEntity> row = cacheRepository.findByCveId(cveId);
            if (row.isEmpty()) return Optional.empty();
            Instant exp = row.get().getExpiresAt();
            if (exp != null && exp.isBefore(Instant.now())) return Optional.empty();
            return row;
        } catch (Exception e) {
            log.debug("Threat-intel cache lookup failed for {}: {}", cveId, e.getMessage());
            return Optional.empty();
        }
    }
}
