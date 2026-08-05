package com.vulnscan.engine.external;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 188 — dark-site readiness for the air-gap catalog appliance.
 *
 * <p>{@code plan()} probes the live appliance and reports what an operator still has to do before a
 * sneakernet transfer; {@code validate()} actually executes each check (Ed25519 round-trip, catalog
 * probe, freshness SLA, warehouse write) and reports pass/fail per step. Operator runbook support —
 * not a certification, not an accreditation service.
 */
@Service
public class AirGapDarkSiteService {

    private static final String CUE =
            "Dark-site readiness runbook — live operator checks, not an accreditation / certification";

    private final AirGapCatalogApplianceService appliance;
    private final AirGapSignedBundleService signedBundles;
    private final AirGapWarehouseService warehouse;

    public AirGapDarkSiteService(AirGapCatalogApplianceService appliance,
                                 AirGapSignedBundleService signedBundles,
                                 AirGapWarehouseService warehouse) {
        this.appliance = appliance;
        this.signedBundles = signedBundles;
        this.warehouse = warehouse;
    }

    @Transactional
    public Map<String, Object> plan(UUID tenantId) {
        List<Map<String, Object>> steps = new ArrayList<>();

        Map<String, Object> signing = signedBundles.selfTestSigning();
        steps.add(step("signing-key",
                "Provision the bundle signing key",
                "POST /api/v1/integrations/airgap/bundle/export-signed",
                truthy(signing.get("ok")),
                truthy(signing.get("ok"))
                        ? "Ed25519 session key ready (keyId=" + signing.get("keyId") + ")"
                        : String.valueOf(signing.get("detail"))));

        Map<String, Object> summary = appliance.summary(tenantId);
        int ready = num(summary.get("ready"));
        int seeded = num(summary.get("seeded"));
        int stale = num(summary.get("stale"));
        int missing = num(summary.get("missing"));
        steps.add(step("catalog-appliance",
                "Seed the offline catalog domains",
                "POST /api/v1/integrations/airgap/bundle/sync {\"forceSeed\":true,\"dryRun\":false}",
                ready + seeded >= 1,
                "ready=" + ready + " seeded=" + seeded + " stale=" + stale + " missing=" + missing));

        Map<String, Object> freshness = appliance.freshness(tenantId);
        int openStale = num(freshness.get("openStaleCount"));
        int fresh = num(freshness.get("freshCount"));
        steps.add(step("freshness-sla",
                "Close the freshness SLA before the transfer window",
                "GET /api/v1/integrations/airgap/freshness",
                openStale == 0 && fresh >= 1,
                "fresh=" + fresh + " openStale=" + openStale
                        + " missing=" + num(freshness.get("missingCount"))));

        boolean warehouseReady = warehouseDirUsable();
        steps.add(step("warehouse-dir",
                "Mount writable media for the signed bundle warehouse",
                "POST /api/v1/integrations/airgap/warehouse/store",
                warehouseReady,
                (warehouseReady ? "writable: " : "not writable: ") + warehouse.warehouseDir()));

        int readySteps = 0;
        for (Map<String, Object> s : steps) {
            if (truthy(s.get("ready"))) readySteps++;
        }

        Map<String, Object> out = shell();
        out.put("stepCount", steps.size());
        out.put("readyCount", readySteps);
        out.put("blockedCount", steps.size() - readySteps);
        out.put("steps", steps);
        out.put("runbook", "docs/airgap-dark-site.md");
        return out;
    }

    @Transactional
    public Map<String, Object> validate(Map<String, Object> body, UUID tenantId) {
        List<Map<String, Object>> results = new ArrayList<>();

        Map<String, Object> signing = signedBundles.selfTestSigning();
        results.add(result("signing-key", truthy(signing.get("ok")), String.valueOf(signing.get("detail"))));

        Map<String, Object> summary = appliance.summary(tenantId);
        int seeded = num(summary.get("seeded")) + num(summary.get("ready"));
        results.add(result("catalog-appliance", seeded >= 1,
                "domains probed=" + sizeOf(summary.get("domains")) + " ready+seeded=" + seeded
                        + " missing=" + num(summary.get("missing"))));

        Map<String, Object> freshness = appliance.freshness(tenantId);
        int fresh = num(freshness.get("freshCount"));
        int openStale = num(freshness.get("openStaleCount"));
        results.add(result("freshness-sla", fresh >= 1 && openStale == 0,
                "fresh=" + fresh + " openStale=" + openStale
                        + " oldestVerifiedAt=" + freshness.get("oldestVerifiedAt")));

        Map<String, Object> warehouseProbe = warehouse.probeWarehouseDir();
        results.add(result("warehouse-dir", truthy(warehouseProbe.get("ok")),
                String.valueOf(warehouseProbe.get("detail"))));

        int passed = 0;
        for (Map<String, Object> r : results) {
            if (truthy(r.get("ok"))) passed++;
        }

        Map<String, Object> out = shell();
        out.put("dryRun", body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun"))));
        out.put("stepResults", results);
        out.put("passed", passed);
        out.put("failed", results.size() - passed);
        out.put("overallPass", passed == results.size());
        out.put("runbook", "docs/airgap-dark-site.md");
        return out;
    }

    private boolean warehouseDirUsable() {
        Path dir = Paths.get(warehouse.warehouseDir());
        Path probe = dir;
        while (probe != null && !Files.exists(probe)) {
            probe = probe.getParent();
        }
        return probe != null && Files.isDirectory(probe) && Files.isWritable(probe);
    }

    private static Map<String, Object> step(String id, String title, String action,
                                            boolean ready, String observed) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("title", title);
        row.put("action", action);
        row.put("ready", ready);
        row.put("observed", observed);
        return row;
    }

    private static Map<String, Object> result(String id, boolean ok, String detail) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("ok", ok);
        row.put("detail", detail);
        return row;
    }

    private Map<String, Object> shell() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("appliance", "air-gap-dark-site-lite");
        out.put("wave", 188);
        out.put("cue", CUE);
        return out;
    }

    private static boolean truthy(Object v) {
        return v instanceof Boolean b ? b : Boolean.parseBoolean(String.valueOf(v));
    }

    private static int num(Object v) {
        if (v instanceof Number n) return n.intValue();
        try {
            return v == null ? 0 : Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static int sizeOf(Object v) {
        return v instanceof List<?> list ? list.size() : 0;
    }
}
