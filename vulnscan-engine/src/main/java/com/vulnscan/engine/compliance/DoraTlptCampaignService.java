package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wave 423 — DORA TLPT campaign binder lite.
 * Lifecycle over TLPT pack shells — not ESMA/ECB live filing / not TLPT consultancy SaaS.
 */
@Service
public class DoraTlptCampaignService {

    public static final String CUE =
            "DORA TLPT campaign lite — supervisory pack lifecycle cues; not ESMA/ECB live filing";

    private final ObjectProvider<DoraSupervisoryExportService> doraExportProvider;
    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> campaigns = new ConcurrentHashMap<>();
    private final AtomicInteger seq = new AtomicInteger();

    public DoraTlptCampaignService(ObjectProvider<DoraSupervisoryExportService> doraExportProvider,
                                   AuditService auditService) {
        this.doraExportProvider = doraExportProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        List<Map<String, Object>> seeded = forceSeed ? seed() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> c : seeded) campaigns.put(String.valueOf(c.get("id")), c);
            auditService.record("DORA_TLPT_CAMPAIGN_SYNC", actor, "DoraTlptCampaign", "seed",
                    "count=" + seeded.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("campaigns", dryRun ? seeded : new ArrayList<>(campaigns.values()));
        out.put("wave", 423);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (campaigns.isEmpty()) {
            sync(Map.of("dryRun", false, "forceSeed", true), tenantId, actor);
        }

        DoraSupervisoryExportService dora = doraExportProvider.getIfAvailable();
        Map<String, Object> exportCue = new LinkedHashMap<>();
        exportCue.put("available", dora != null);
        exportCue.put("packType", "TLPT");

        List<Map<String, Object>> results = new ArrayList<>();
        int gaps = 0;
        for (Map<String, Object> c : campaigns.values()) {
            Map<String, Object> row = new LinkedHashMap<>(c);
            String status = String.valueOf(c.getOrDefault("status", "DRAFT"));
            boolean ready = "READY".equalsIgnoreCase(status) || "CLOSED".equalsIgnoreCase(status);
            row.put("passed", ready);
            if (!ready) {
                gaps++;
                row.put("gap", "campaign not READY — complete purple-team binder cues");
            }
            results.add(row);
        }

        if (!dryRun) {
            auditService.record("DORA_TLPT_CAMPAIGN_EVAL", actor, "DoraTlptCampaign", "evaluate",
                    "gaps=" + gaps, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("count", results.size());
        out.put("gapCount", gaps);
        out.put("passed", gaps == 0);
        out.put("campaigns", results);
        out.put("supervisoryExport", exportCue);
        out.put("wave", 423);
        out.put("cue", CUE);
        return out;
    }

    private List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(campaign("Lab DE TLPT 2026", "DE", "BaFin/ECB (lab)", "DRAFT"));
        list.add(campaign("Lab FR TLPT shell", "FR", "ACPR (lab)", "READY"));
        return list;
    }

    private Map<String, Object> campaign(String name, String ms, String authority, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", "tlpt-" + seq.incrementAndGet());
        m.put("name", name);
        m.put("memberState", ms);
        m.put("authority", authority);
        m.put("status", status.toUpperCase(Locale.ROOT));
        m.put("packType", "TLPT");
        m.put("updatedAt", Instant.now().toString());
        return m;
    }
}
