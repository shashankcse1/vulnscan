package com.vulnscan.engine.cnapp;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * Aggregates ZERO_TRUST findings into a posture panel for Gateway / Istio / OpenAPI / Ingress.
 */
@Service
public class ZeroTrustPostureService {

    private final FindingRepository findingRepository;

    public ZeroTrustPostureService(FindingRepository findingRepository) {
        this.findingRepository = findingRepository;
    }

    public Map<String, Object> summary(UUID tenantId) {
        List<FindingEntity> source = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);

        Map<String, Long> byControl = new TreeMap<>();
        List<Map<String, Object>> gaps = new ArrayList<>();
        int open = 0;
        int critical = 0;
        int intentionalPublic = 0;

        for (FindingEntity f : source) {
            if (f.getCategory() != FindingCategory.ZERO_TRUST) continue;
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (!TenantScope.visible(f.getTenantId(), tenantId)) continue;
            open++;
            String sub = f.getSubCategory() == null ? "ZT_OTHER" : f.getSubCategory();
            byControl.merge(controlClass(sub), 1L, Long::sum);
            if (f.getSeverity() != null && "CRITICAL".equals(f.getSeverity().name())) critical++;
            if ("ZT_INTENTIONAL_PUBLIC".equals(sub)) intentionalPublic++;
            if (gaps.size() < 40 && !"ZT_OK".equals(sub) && !"ZT_INTENTIONAL_PUBLIC".equals(sub)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("id", f.getId().toString());
                row.put("title", f.getTitle());
                row.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
                row.put("control", controlClass(sub));
                row.put("subCategory", sub);
                row.put("location", f.getLocation());
                row.put("riskScore", f.getRiskScore());
                gaps.add(row);
            }
        }

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("openGaps", open);
        m.put("criticalGaps", critical);
        m.put("intentionalPublic", intentionalPublic);
        m.put("byControl", byControl);
        m.put("topGaps", gaps);
        m.put("engine", "builtin-zero-trust@0.2");
        m.put("tenantId", tenantId == null ? null : tenantId.toString());
        return m;
    }

    static String controlClass(String sub) {
        String s = sub == null ? "" : sub.toUpperCase(Locale.ROOT);
        if (s.contains("GATEWAY")) return "Gateway API";
        if (s.startsWith("ZT_MESH") || s.contains("MESH_")) return "Istio / mesh";
        if (s.contains("NETWORK") || s.contains("SEGMENTATION")) return "NetworkPolicy";
        if (s.contains("ENCRYPTION")) return "Encryption / TLS";
        if (s.contains("IDENTITY") || s.contains("WORKLOAD")) return "Workload identity";
        if (s.contains("INTENTIONAL")) return "Intentional public";
        if (s.contains("UNPROTECTED") || s.contains("API")) return "OpenAPI / routes";
        if (s.contains("EXPLICIT_TRUST")) return "Ingress / exposure";
        return "Other ZT";
    }
}
