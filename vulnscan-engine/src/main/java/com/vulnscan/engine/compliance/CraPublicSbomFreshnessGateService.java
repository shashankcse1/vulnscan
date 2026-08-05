package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.SyftCatalogSyncService;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 298 — Syft/OSV SBOM freshness gate for CRA public SBOM.
 * Compare published SBOM age vs optional new CycloneDX — not Dependency-Track SaaS.
 */
@Service
public class CraPublicSbomFreshnessGateService {

    public static final String CUE =
            "CRA public SBOM freshness gate — age check vs Syft cue; not Dependency-Track SaaS";

    private static final long STALE_HOURS = 168;

    private final CraPublicSbomService publicSbomService;
    private final SyftCatalogSyncService syftCatalogSync;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraPublicSbomFreshnessGateService(CraPublicSbomService publicSbomService,
                                             SyftCatalogSyncService syftCatalogSync,
                                             AuditService auditService) {
        this.publicSbomService = publicSbomService;
        this.syftCatalogSync = syftCatalogSync;
        this.auditService = auditService;
    }

    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> pub = publicSbomService.summary(tenantId);
        Map<String, Object> syft = syftCatalogSync.summary(tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("publishedSboms", pub.get("published"));
        out.put("totalComponents", pub.get("totalComponents"));
        out.put("syftCatalogs", syft.get("catalogs"));
        out.put("staleThresholdHours", STALE_HOURS);
        out.put("wave", 298);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        if (forceSeed) {
            publicSbomService.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            publicSbomService.publish(Map.of("dryRun", false), tenantId, actor);
        }

        Map<String, Object> listed = publicSbomService.listPublished(tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) listed.getOrDefault("items", List.of());

        String productRemoteId = body == null || body.get("productRemoteId") == null
                ? null : String.valueOf(body.get("productRemoteId")).trim();
        Map<String, Object> target = pickTarget(items, productRemoteId);

        Instant reference = resolveReferenceInstant(target, body);
        long ageHours = reference == null ? STALE_HOURS + 1
                : Duration.between(reference, Instant.now()).toHours();
        boolean stale = ageHours >= STALE_HOURS;
        boolean hasNewSbom = body != null && body.get("cycloneDx") != null;

        if (hasNewSbom) {
            stale = false;
            ageHours = 0;
        }

        auditService.record("CRA_SBOM_FRESHNESS_GATE", actor, "CraPublicSbomFreshnessGate",
                productRemoteId == null ? "latest" : productRemoteId,
                "stale=" + stale + " ageHours=" + ageHours, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("freshness", stale ? "stale" : "fresh");
        out.put("stale", stale);
        out.put("ageHours", ageHours);
        out.put("productRemoteId", target == null ? null : target.get("productRemoteId"));
        out.put("recommendRescan", stale || hasNewSbom);
        out.put("syftCatalogCue", syftCatalogSync.summary(tenantId));
        out.put("wave", 298);
        out.put("cue", CUE);
        return out;
    }

    /**
     * Wave 312 — public-safe SBOM freshness cue for anonymous CRA portal (no tenant UUIDs).
     */
    public Map<String, Object> publicCue(UUID tenantId) {
        Map<String, Object> eval = evaluate(Map.of(), tenantId, "public-portal");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sbomFreshness", eval.get("freshness"));
        out.put("ageHours", eval.get("ageHours"));
        out.put("recommendRescan", eval.get("recommendRescan"));
        out.put("stale", eval.get("stale"));
        out.put("staleThresholdHours", STALE_HOURS);
        out.put("wave", 312);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> pickTarget(List<Map<String, Object>> items, String productRemoteId) {
        if (items.isEmpty()) return null;
        if (productRemoteId != null && !productRemoteId.isBlank()) {
            for (Map<String, Object> i : items) {
                if (productRemoteId.equals(String.valueOf(i.get("productRemoteId")))) return i;
            }
        }
        return items.get(0);
    }

    private Instant resolveReferenceInstant(Map<String, Object> target, Map<String, Object> body) {
        if (body != null && body.get("cycloneDx") != null) {
            return Instant.now();
        }
        if (target != null && target.get("publishedAt") != null) {
            try {
                return Instant.parse(String.valueOf(target.get("publishedAt")));
            } catch (Exception ignored) {
                // fall through
            }
        }
        Map<String, Object> syft = syftCatalogSync.summary(null);
        Object lastSync = syft.get("lastSyncAt");
        if (lastSync != null) {
            try {
                return Instant.parse(String.valueOf(lastSync));
            } catch (Exception ignored) {
                // fall through
            }
        }
        return null;
    }
}
