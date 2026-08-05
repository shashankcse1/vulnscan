package com.vulnscan.engine.compliance;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 292 — NIS2 entity × Art.21 measures coverage board lite.
 * Composes entity registry × measures library — not national registry SaaS.
 */
@Service
public class Nis2EntityMeasuresCoverageService {

    public static final String CUE =
            "NIS2 entity × Art.21 coverage board lite — heuristic matrix; not national registry SaaS";

    private static final Set<String> ESSENTIAL_REQUIRED = Set.of(
            "RISK_ANALYSIS", "INCIDENT_HANDLING", "BC_DR", "SUPPLY_CHAIN",
            "ACCESS_CONTROL", "CRYPTO", "VULN_HANDLING", "CYBER_HYGIENE", "MFA_PRIVILEGED");
    private static final Set<String> OTHER_REQUIRED = Set.of(
            "RISK_ANALYSIS", "INCIDENT_HANDLING", "VULN_HANDLING", "CYBER_HYGIENE");

    private final Nis2EntityRegistryService entityRegistryService;
    private final Nis2Art21MeasuresService measuresService;

    public Nis2EntityMeasuresCoverageService(Nis2EntityRegistryService entityRegistryService,
                                             Nis2Art21MeasuresService measuresService) {
        this.entityRegistryService = entityRegistryService;
        this.measuresService = measuresService;
    }

    public Map<String, Object> summary(UUID tenantId) {
        Map<String, Object> matrix = buildMatrix(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entities", matrix.get("entityCount"));
        out.put("measures", matrix.get("measureCount"));
        out.put("cellsPresent", matrix.get("cellsPresent"));
        out.put("cellsGap", matrix.get("cellsGap"));
        out.put("coveragePercent", matrix.get("coveragePercent"));
        out.put("wave", 292);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        measuresService.evaluate(Map.of("dryRun", false), tenantId, actor);
        Map<String, Object> matrix = buildMatrix(tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluated", true);
        out.put("matrix", matrix);
        out.put("wave", 292);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> export(UUID tenantId) {
        Map<String, Object> matrix = buildMatrix(tenantId);
        Map<String, Object> pack = new LinkedHashMap<>();
        pack.put("format", "NIS2_ENTITY_MEASURES_COVERAGE_EXPORT");
        pack.put("wave", 292);
        pack.put("generatedAt", Instant.now().toString());
        pack.put("tenantId", tenantId == null ? null : tenantId.toString());
        pack.put("summary", summary(tenantId));
        pack.put("matrix", matrix);
        pack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", pack);
        out.put("wave", 292);
        out.put("cue", CUE);
        return out;
    }

    /** Excerpt for authority pack payloads. */
    public Map<String, Object> excerpt(UUID tenantId) {
        Map<String, Object> s = summary(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("coveragePercent", s.get("coveragePercent"));
        out.put("cellsPresent", s.get("cellsPresent"));
        out.put("cellsGap", s.get("cellsGap"));
        out.put("wave", 292);
        return out;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> buildMatrix(UUID tenantId) {
        List<Map<String, Object>> entities = (List<Map<String, Object>>)
                entityRegistryService.list(tenantId).get("entities");
        List<Map<String, Object>> measures = (List<Map<String, Object>>)
                measuresService.list(tenantId).get("measures");

        Map<String, String> measureStatus = new LinkedHashMap<>();
        for (Map<String, Object> m : measures) {
            measureStatus.put(String.valueOf(m.get("code")), String.valueOf(m.get("status")));
        }

        List<Map<String, Object>> rows = new ArrayList<>();
        int cellsPresent = 0, cellsGap = 0, cellsTotal = 0;

        for (Map<String, Object> entity : entities) {
            String criticality = String.valueOf(entity.get("criticality"));
            Set<String> required = "ESSENTIAL".equals(criticality) ? ESSENTIAL_REQUIRED : OTHER_REQUIRED;
            List<Map<String, Object>> cells = new ArrayList<>();

            for (String code : required) {
                String mStatus = measureStatus.getOrDefault(code, "UNKNOWN");
                String cellStatus = "PRESENT".equals(mStatus) ? "PRESENT" : "GAP";
                if ("PRESENT".equals(cellStatus)) cellsPresent++;
                else cellsGap++;
                cellsTotal++;

                Map<String, Object> cell = new LinkedHashMap<>();
                cell.put("measureCode", code);
                cell.put("status", cellStatus);
                cell.put("measureStatus", mStatus);
                cells.add(cell);
            }

            Map<String, Object> row = new LinkedHashMap<>();
            row.put("entityId", entity.get("id"));
            row.put("entityName", entity.get("name"));
            row.put("criticality", criticality);
            row.put("requiredMeasures", required.size());
            row.put("cells", cells);
            rows.add(row);
        }

        double coverage = cellsTotal == 0 ? 0.0
                : Math.round(100.0 * cellsPresent / cellsTotal * 10.0) / 10.0;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entityCount", entities.size());
        out.put("measureCount", measures.size());
        out.put("cellsPresent", cellsPresent);
        out.put("cellsGap", cellsGap);
        out.put("cellsTotal", cellsTotal);
        out.put("coveragePercent", coverage);
        out.put("rows", rows);
        out.put("generatedAt", Instant.now().toString());
        return out;
    }
}
