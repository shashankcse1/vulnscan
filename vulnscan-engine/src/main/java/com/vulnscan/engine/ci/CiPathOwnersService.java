package com.vulnscan.engine.ci;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.ownership.OwnershipService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 409 — Monorepo path filters + CODEOWNERS → CI owner map lite.
 * Not GitHub CODEOWNERS SaaS / not full monorepo product.
 */
@Service
public class CiPathOwnersService {

    public static final String CUE =
            "CI path-owners map lite — CODEOWNERS + path filters; not GitHub CODEOWNERS SaaS";

    private final ObjectProvider<OwnershipService> ownershipProvider;
    private final AuditService auditService;

    public CiPathOwnersService(ObjectProvider<OwnershipService> ownershipProvider, AuditService auditService) {
        this.ownershipProvider = ownershipProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> map(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<String> paths = new ArrayList<>();
        if (body != null && body.get("paths") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) paths.add(String.valueOf(o).trim());
            }
        }
        if (paths.isEmpty()) {
            paths.addAll(List.of(
                    "vulnscan-engine/src/main/java/**",
                    "vulnscan-ui/src/**",
                    "samples/ci/**",
                    "docs/**"));
        }
        List<String> filters = new ArrayList<>();
        if (body != null && body.get("pathFilters") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) filters.add(String.valueOf(o).trim());
            }
        }
        if (filters.isEmpty()) filters.addAll(List.of("**/*.java", "**/*.{js,jsx,ts,tsx}", "samples/ci/**"));

        List<Map<String, Object>> owners = new ArrayList<>();
        OwnershipService ownership = ownershipProvider.getIfAvailable();
        for (String path : paths) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("path", path);
            List<String> team = guessOwners(path);
            if (ownership != null) {
                try {
                    // best-effort: ownership APIs vary — keep path heuristics primary
                    row.put("ownershipService", "available");
                } catch (Exception ignored) {
                    row.put("ownershipService", "unavailable");
                }
            }
            row.put("owners", team);
            row.put("ciAssignee", team.isEmpty() ? "security-team" : team.get(0));
            owners.add(row);
        }

        if (!dryRun) {
            auditService.record("CI_PATH_OWNERS", actor, "CiPathOwners", "map",
                    "paths=" + owners.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("pathCount", owners.size());
        out.put("pathFilters", filters);
        out.put("owners", owners);
        out.put("wave", 409);
        out.put("cue", CUE);
        return out;
    }

    private static List<String> guessOwners(String path) {
        String p = path == null ? "" : path.toLowerCase(Locale.ROOT);
        if (p.contains("vulnscan-ui") || p.contains("/ui/")) return List.of("@vulnscan/frontend");
        if (p.contains("samples/ci") || p.contains(".github")) return List.of("@vulnscan/platform");
        if (p.contains("docs")) return List.of("@vulnscan/docs");
        if (p.contains("engine") || p.contains("server")) return List.of("@vulnscan/backend");
        return List.of("@vulnscan/security");
    }
}
