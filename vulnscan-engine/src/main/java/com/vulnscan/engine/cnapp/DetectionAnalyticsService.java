package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.EdrAlertEntity;
import com.vulnscan.core.entity.EdrIncidentEntity;
import com.vulnscan.core.entity.EdrSyncedAssetEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.EdrAlertRepository;
import com.vulnscan.core.repository.EdrIncidentRepository;
import com.vulnscan.core.repository.EdrSyncedAssetRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 7 — Falcon Activity-style detection timeline + MITRE tactic map over EDR alerts,
 * incidents, Falco cues, and high-risk findings. Control-plane correlation, not OverWatch SaaS.
 */
@Service
public class DetectionAnalyticsService {

    private final EdrAlertRepository alertRepository;
    private final EdrIncidentRepository incidentRepository;
    private final EdrSyncedAssetRepository syncedAssetRepository;
    private final FindingRepository findingRepository;
    private final RuntimeIngestService runtimeIngestService;

    public DetectionAnalyticsService(EdrAlertRepository alertRepository,
                                     EdrIncidentRepository incidentRepository,
                                     EdrSyncedAssetRepository syncedAssetRepository,
                                     FindingRepository findingRepository,
                                     RuntimeIngestService runtimeIngestService) {
        this.alertRepository = alertRepository;
        this.incidentRepository = incidentRepository;
        this.syncedAssetRepository = syncedAssetRepository;
        this.findingRepository = findingRepository;
        this.runtimeIngestService = runtimeIngestService;
    }

    /** 1) Unified detection timeline (newest first). */
    public Map<String, Object> timeline(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 100));
        List<Map<String, Object>> events = new ArrayList<>();

        for (EdrAlertEntity a : alertRepository.findTop100ByOrderByCreatedAtDesc()) {
            events.add(event("EDR_ALERT", a.getCreatedAt(), a.getSeverity(), a.getTitle(),
                    a.getHostname(), a.getTactic(), a.getTechnique(), a.getId().toString(),
                    a.getProvider()));
        }
        for (EdrIncidentEntity i : incidentRepository.findTop100ByOrderByUpdatedAtDesc()) {
            events.add(event("EDR_INCIDENT", i.getCreatedAt(), i.getSeverity(), i.getTitle(),
                    i.getHostname(), guessTactic(i.getTitle() + " " + i.getSummary()), null,
                    i.getId().toString(), i.getProvider()));
        }
        try {
            for (Map<String, Object> cue : runtimeIngestService.issueCues(25)) {
                Instant ts = Instant.now();
                events.add(event("RUNTIME_FALCO", ts,
                        String.valueOf(cue.getOrDefault("severity", "HIGH")),
                        String.valueOf(cue.getOrDefault("title", cue.getOrDefault("rule", "Falco"))),
                        String.valueOf(cue.getOrDefault("hostname", "")),
                        guessTactic(String.valueOf(cue.getOrDefault("title", ""))),
                        null, String.valueOf(cue.getOrDefault("externalId", "falco")),
                        "falco"));
            }
        } catch (Exception ignored) {
            // runtime optional
        }
        for (EdrSyncedAssetEntity falco : syncedAssetRepository.findByKindOrderByNameAsc("falco")) {
            events.add(event("FALCO_SYNC", falco.getSyncedAt() == null ? Instant.now() : falco.getSyncedAt(),
                    falco.getStatus(), falco.getName(), null,
                    guessTactic(falco.getName()), null, falco.getId().toString(), falco.getProvider()));
        }
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        for (FindingEntity f : findings) {
            if (f.getRiskScore() < 70 && !f.isKev()) continue;
            events.add(event("FINDING", f.getLastSeen() == null ? f.getFirstSeen() : f.getLastSeen(),
                    f.getSeverity() == null ? "MEDIUM" : f.getSeverity().name(),
                    f.getTitle(), f.getLocation(),
                    guessTactic(f.getTitle() + " " + f.getCategory()),
                    null, f.getId().toString(), f.getEngineUsed()));
        }

        events.sort(Comparator.comparing((Map<String, Object> e) ->
                Instant.parse(String.valueOf(e.get("at")))).reversed());
        if (events.size() > cap) events = new ArrayList<>(events.subList(0, cap));

        Map<String, Integer> bySource = new LinkedHashMap<>();
        for (Map<String, Object> e : events) {
            bySource.merge(String.valueOf(e.get("source")), 1, Integer::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("events", events);
        out.put("count", events.size());
        out.put("bySource", bySource);
        out.put("tenantId", tid(tenantId));
        out.put("cue", "Falcon Activity-style timeline over EDR/runtime/findings (not OverWatch)");
        return out;
    }

    /** 2) MITRE ATT&CK tactic coverage map. */
    public Map<String, Object> mitreMap(int limit, UUID tenantId) {
        int cap = Math.max(1, Math.min(limit, 50));
        Map<String, List<Map<String, Object>>> byTactic = new LinkedHashMap<>();
        for (String t : List.of(
                "Initial Access", "Execution", "Persistence", "Privilege Escalation",
                "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Exfiltration", "Command and Control", "Impact")) {
            byTactic.put(t, new ArrayList<>());
        }

        for (EdrAlertEntity a : alertRepository.findTop100ByOrderByCreatedAtDesc()) {
            String tactic = normalizeTactic(a.getTactic(), a.getTitle() + " " + a.getIoaName());
            addHit(byTactic, tactic, "EDR_ALERT", a.getTitle(), a.getSeverity(),
                    a.getTechnique(), a.getHostname());
        }
        try {
            for (Map<String, Object> cue : runtimeIngestService.issueCues(40)) {
                String title = String.valueOf(cue.getOrDefault("title", cue.getOrDefault("rule", "")));
                String tactic = normalizeTactic(null, title);
                addHit(byTactic, tactic, "FALCO", title,
                        String.valueOf(cue.getOrDefault("severity", "HIGH")),
                        null, String.valueOf(cue.getOrDefault("hostname", "")));
            }
        } catch (Exception ignored) {
            // optional
        }
        List<FindingEntity> findings = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        for (FindingEntity f : findings) {
            if (f.getCategory() == null) continue;
            String tactic = switch (f.getCategory().name()) {
                case "SECRET" -> "Credential Access";
                case "NETWORK", "ZERO_TRUST" -> "Initial Access";
                case "AGENT_GAP" -> "Defense Evasion";
                case "CVE", "SCA" -> "Execution";
                case "MISCONFIG" -> "Persistence";
                default -> guessTactic(f.getTitle());
            };
            addHit(byTactic, tactic, "FINDING", f.getTitle(),
                    f.getSeverity() == null ? "MEDIUM" : f.getSeverity().name(),
                    f.getCweId(), f.getLocation());
        }

        List<Map<String, Object>> tactics = new ArrayList<>();
        int covered = 0;
        for (Map.Entry<String, List<Map<String, Object>>> e : byTactic.entrySet()) {
            List<Map<String, Object>> hits = e.getValue();
            if (!hits.isEmpty()) covered++;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("tactic", e.getKey());
            row.put("hitCount", hits.size());
            row.put("covered", !hits.isEmpty());
            row.put("samples", hits.size() > cap ? hits.subList(0, Math.min(5, hits.size())) : hits.stream().limit(5).toList());
            tactics.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tactics", tactics);
        out.put("coveredTactics", covered);
        out.put("totalTactics", byTactic.size());
        out.put("coveragePercent", Math.round(100.0 * covered / byTactic.size()));
        out.put("tenantId", tid(tenantId));
        out.put("cue", "MITRE tactic map from EDR tactics + Falco/finding heuristics");
        return out;
    }

    private static void addHit(Map<String, List<Map<String, Object>>> byTactic, String tactic,
                               String source, String title, String severity, String technique, String host) {
        List<Map<String, Object>> list = byTactic.get(tactic);
        if (list == null) {
            list = byTactic.computeIfAbsent("Discovery", k -> new ArrayList<>());
        }
        if (list.size() >= 40) return;
        Map<String, Object> hit = new LinkedHashMap<>();
        hit.put("source", source);
        hit.put("title", title);
        hit.put("severity", severity);
        hit.put("technique", technique);
        hit.put("host", host);
        list.add(hit);
    }

    private static Map<String, Object> event(String source, Instant at, String severity, String title,
                                             String host, String tactic, String technique,
                                             String id, String provider) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("source", source);
        e.put("at", (at == null ? Instant.now() : at).toString());
        e.put("severity", severity == null ? "MEDIUM" : severity);
        e.put("title", title);
        e.put("host", host);
        e.put("tactic", tactic);
        e.put("technique", technique);
        e.put("id", id);
        e.put("provider", provider);
        return e;
    }

    static String guessTactic(String blob) {
        return normalizeTactic(null, blob);
    }

    static String normalizeTactic(String raw, String blob) {
        String s = ((raw == null ? "" : raw) + " " + (blob == null ? "" : blob)).toLowerCase(Locale.ROOT);
        if (s.contains("credential") || s.contains("password") || s.contains("secret") || s.contains("token"))
            return "Credential Access";
        if (s.contains("lateral") || s.contains("smb") || s.contains("psexec") || s.contains("rdp"))
            return "Lateral Movement";
        if (s.contains("exfil") || s.contains("transfer") || s.contains("upload"))
            return "Exfiltration";
        if (s.contains("c2") || s.contains("beacon") || s.contains("command and control") || s.contains("dns tunneling"))
            return "Command and Control";
        if (s.contains("privilege") || s.contains("admin") || s.contains("escalat"))
            return "Privilege Escalation";
        if (s.contains("persist") || s.contains("cron") || s.contains("systemd") || s.contains("startup"))
            return "Persistence";
        if (s.contains("defense") || s.contains("disable") || s.contains("tamper") || s.contains("evasion"))
            return "Defense Evasion";
        if (s.contains("discover") || s.contains("enumerate") || s.contains("scan") || s.contains("recon"))
            return "Discovery";
        if (s.contains("collect") || s.contains("screenshot") || s.contains("keylog"))
            return "Collection";
        if (s.contains("impact") || s.contains("ransom") || s.contains("wipe") || s.contains("encrypt"))
            return "Impact";
        if (s.contains("exec") || s.contains("script") || s.contains("shell") || s.contains("cmd"))
            return "Execution";
        if (s.contains("phish") || s.contains("initial") || s.contains("exploit") || s.contains("public"))
            return "Initial Access";
        if (raw != null && !raw.isBlank()) {
            for (String t : List.of(
                    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
                    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
                    "Collection", "Exfiltration", "Command and Control", "Impact")) {
                if (raw.equalsIgnoreCase(t) || raw.toLowerCase(Locale.ROOT).contains(t.toLowerCase(Locale.ROOT))) {
                    return t;
                }
            }
        }
        return "Discovery";
    }

    private static String tid(UUID tenantId) {
        return tenantId == null ? null : tenantId.toString();
    }
}
