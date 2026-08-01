package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 10 — ASM / exposure depth: ranked external surface, port/service taxonomy,
 * exposure change feed. Control-plane cues over inventory — not a commercial ASM crawler.
 */
@Service
public class AsmDepthService {

    private static final Pattern PORT = Pattern.compile("opens:([^/]+)/(\\d+)");

    private static final Map<Integer, String> WELL_KNOWN = Map.ofEntries(
            Map.entry(22, "ssh"),
            Map.entry(23, "telnet"),
            Map.entry(25, "smtp"),
            Map.entry(53, "dns"),
            Map.entry(80, "http"),
            Map.entry(110, "pop3"),
            Map.entry(143, "imap"),
            Map.entry(443, "https"),
            Map.entry(445, "smb"),
            Map.entry(993, "imaps"),
            Map.entry(995, "pop3s"),
            Map.entry(1433, "mssql"),
            Map.entry(1521, "oracle"),
            Map.entry(3306, "mysql"),
            Map.entry(3389, "rdp"),
            Map.entry(5432, "postgres"),
            Map.entry(5900, "vnc"),
            Map.entry(6379, "redis"),
            Map.entry(8080, "http-alt"),
            Map.entry(8443, "https-alt"),
            Map.entry(9200, "elasticsearch"),
            Map.entry(27017, "mongodb"));

    private final AttackSurfaceService attackSurfaceService;
    private final CloudAssetRepository assetRepository;
    private final FindingRepository findingRepository;

    public AsmDepthService(AttackSurfaceService attackSurfaceService,
                           CloudAssetRepository assetRepository,
                           FindingRepository findingRepository) {
        this.attackSurfaceService = attackSurfaceService;
        this.assetRepository = assetRepository;
        this.findingRepository = findingRepository;
    }

    /** Ranked external attack surface with service taxonomy labels. */
    public Map<String, Object> ranked(int limit, UUID tenantId) {
        Map<String, Object> base = attackSurfaceService.exposure(limit, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> surfaces = new ArrayList<>(
                (List<Map<String, Object>>) base.getOrDefault("surfaces", List.of()));
        for (Map<String, Object> row : surfaces) {
            @SuppressWarnings("unchecked")
            List<String> ports = (List<String>) row.getOrDefault("openPorts", List.of());
            List<Map<String, Object>> services = classifyPorts(ports);
            row.put("services", services);
            row.put("serviceLabels", services.stream().map(s -> String.valueOf(s.get("service"))).distinct().toList());
            row.put("category", "ASM_EXPOSURE");
            row.put("title", "Exposed surface: " + row.getOrDefault("name", "?"));
            boolean admin = services.stream().anyMatch(s -> Boolean.TRUE.equals(s.get("adminRemote")));
            row.put("adminRemote", admin);
            if (admin) {
                int score = ((Number) row.getOrDefault("riskScore", 50)).intValue();
                row.put("riskScore", Math.min(100, score + 10));
            }
        }
        surfaces.sort((a, b) -> Integer.compare(
                ((Number) b.getOrDefault("riskScore", 0)).intValue(),
                ((Number) a.getOrDefault("riskScore", 0)).intValue()));

        Map<String, Object> out = new LinkedHashMap<>(base);
        out.put("surfaces", surfaces);
        out.put("count", surfaces.size());
        out.put("cue", "Wave 10 ranked ASM with port→service taxonomy — not a commercial crawler");
        return out;
    }

    /** Port/service taxonomy rollup across the inventory graph. */
    public Map<String, Object> portTaxonomy(UUID tenantId) {
        Map<String, Object> base = attackSurfaceService.exposure(100, tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> surfaces = (List<Map<String, Object>>) base.getOrDefault("surfaces", List.of());
        Map<String, Integer> byService = new LinkedHashMap<>();
        Map<String, Integer> byFamily = new LinkedHashMap<>();
        Map<Integer, Integer> byPort = new LinkedHashMap<>();
        int adminRemote = 0;
        int dbExposed = 0;
        int webExposed = 0;
        for (Map<String, Object> row : surfaces) {
            @SuppressWarnings("unchecked")
            List<String> ports = (List<String>) row.getOrDefault("openPorts", List.of());
            for (Map<String, Object> svc : classifyPorts(ports)) {
                String service = String.valueOf(svc.get("service"));
                String family = String.valueOf(svc.get("family"));
                int port = ((Number) svc.get("port")).intValue();
                byService.merge(service, 1, Integer::sum);
                byFamily.merge(family, 1, Integer::sum);
                byPort.merge(port, 1, Integer::sum);
                if (Boolean.TRUE.equals(svc.get("adminRemote"))) adminRemote++;
                if ("database".equals(family)) dbExposed++;
                if ("web".equals(family)) webExposed++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("byService", byService);
        out.put("byFamily", byFamily);
        out.put("byPort", byPort);
        out.put("adminRemoteListeners", adminRemote);
        out.put("databaseListeners", dbExposed);
        out.put("webListeners", webExposed);
        out.put("internetFacing", base.get("internetFacing"));
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Port/service taxonomy from opens:proto/port edges");
        return out;
    }

    /**
     * Exposure change feed: recently-seen public assets + open findings that look like
     * exposure/publicity cues (proxy for delta feed without a history store).
     */
    public Map<String, Object> exposureFeed(int days, int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        int window = Math.max(1, Math.min(days, 90));
        Instant since = Instant.now().minus(Duration.ofDays(window));
        List<Map<String, Object>> events = new ArrayList<>();

        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        for (CloudAssetEntity a : assets) {
            if (!a.isPublicExposure()) continue;
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            if (seen.isBefore(since)) continue;
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("kind", "PUBLIC_ASSET");
            ev.put("category", "EXPOSURE_FEED");
            ev.put("title", "Public asset active: " + (a.getName() == null ? a.getId() : a.getName()));
            ev.put("assetId", a.getId().toString());
            ev.put("name", a.getName());
            ev.put("type", a.getAssetType());
            ev.put("provider", a.getProvider());
            ev.put("at", seen.toString());
            ev.put("severity", a.getCriticality() >= 4 ? "CRITICAL" : "HIGH");
            ev.put("owners", AttackPathRankerService.ownersFromTags(a.getTagsJson()));
            events.add(ev);
            if (events.size() >= cap) break;
        }

        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        for (FindingEntity f : findings) {
            if (events.size() >= cap) break;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            String sub = f.getSubCategory() == null ? "" : f.getSubCategory().toUpperCase(Locale.ROOT);
            String title = f.getTitle() == null ? "" : f.getTitle().toUpperCase(Locale.ROOT);
            boolean exposureCue = sub.contains("EXPOSURE") || sub.contains("PUBLIC") || sub.contains("ASM")
                    || title.contains("PUBLIC") || title.contains("INTERNET-FACING")
                    || f.getCategory() == FindingCategory.NETWORK
                    || f.getCategory() == FindingCategory.MISCONFIG
                    || (f.getExposure() != null && f.getExposure().name().contains("PUBLIC"));
            if (!exposureCue) continue;
            Instant at = f.getFirstSeen() == null ? Instant.EPOCH : f.getFirstSeen();
            if (f.getFirstSeen() != null && at.isBefore(since)) continue;
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("kind", "FINDING");
            ev.put("category", "EXPOSURE_FEED");
            ev.put("title", f.getTitle());
            ev.put("findingId", f.getId().toString());
            ev.put("severity", f.getSeverity() == null ? "HIGH" : f.getSeverity().name());
            ev.put("subCategory", f.getSubCategory());
            ev.put("at", at == Instant.EPOCH ? null : at.toString());
            ev.put("location", f.getLocation());
            events.add(ev);
        }

        events.sort((a, b) -> String.valueOf(b.get("at")).compareTo(String.valueOf(a.get("at"))));
        if (events.size() > cap) events = new ArrayList<>(events.subList(0, cap));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("windowDays", window);
        out.put("events", events);
        out.put("count", events.size());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("cue", "Exposure change feed proxy (recent public assets + exposure findings) — not historical ASM delta SaaS");
        return out;
    }

    static List<Map<String, Object>> classifyPorts(List<String> opens) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (opens == null) return out;
        for (String rel : opens) {
            Matcher m = PORT.matcher(rel == null ? "" : rel.toLowerCase(Locale.ROOT));
            if (!m.find()) continue;
            String proto = m.group(1);
            int port = Integer.parseInt(m.group(2));
            String service = WELL_KNOWN.getOrDefault(port, "port-" + port);
            String family = familyOf(port, service);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("raw", rel);
            row.put("proto", proto);
            row.put("port", port);
            row.put("service", service);
            row.put("family", family);
            row.put("adminRemote", port == 22 || port == 3389 || port == 5900 || port == 23);
            row.put("database", "database".equals(family));
            out.add(row);
        }
        return out;
    }

    private static String familyOf(int port, String service) {
        if (port == 22 || port == 3389 || port == 5900 || port == 23) return "admin-remote";
        if (port == 80 || port == 443 || port == 8080 || port == 8443) return "web";
        if (port == 3306 || port == 5432 || port == 1433 || port == 1521 || port == 27017 || port == 6379) {
            return "database";
        }
        if (port == 445 || port == 139) return "file-share";
        if (service.startsWith("port-")) return "other";
        return "service";
    }
}
