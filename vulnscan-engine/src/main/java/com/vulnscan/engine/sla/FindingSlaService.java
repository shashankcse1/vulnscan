package com.vulnscan.engine.sla;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SlaPolicyEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.webhook.WebhookService;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Best-practice SLA aging: severity-based due dates with PUBLIC/KEV accelerators.
 * Wave 40 — optional tenant DB override via {@link #reloadOverride}.
 */
@Service
public class FindingSlaService {

    private final FindingRepository findingRepository;
    private final WebhookService webhookService;
    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());
    private final ObjectMapper json = new ObjectMapper();
    private volatile JsonNode policy;
    private volatile JsonNode overridePolicy;

    public FindingSlaService(FindingRepository findingRepository, WebhookService webhookService) {
        this.findingRepository = findingRepository;
        this.webhookService = webhookService;
    }

    /** Wave 40 — apply tenant SLA policy JSON override (null clears). */
    public void reloadOverride(SlaPolicyEntity entity) {
        if (entity == null || entity.getDefaultsJson() == null || entity.getDefaultsJson().isBlank()) {
            overridePolicy = null;
            return;
        }
        try {
            var root = json.createObjectNode();
            root.set("defaults", json.readTree(entity.getDefaultsJson()));
            if (entity.getAcceleratorsJson() != null && !entity.getAcceleratorsJson().isBlank()) {
                root.set("accelerators", json.readTree(entity.getAcceleratorsJson()));
            }
            overridePolicy = root;
        } catch (Exception e) {
            overridePolicy = null;
        }
    }

    public Map<String, Object> classpathPolicyView() {
        return Map.of(
                "defaults", Map.of(
                        "CRITICAL", daysFor(Severity.CRITICAL, false, false),
                        "HIGH", daysFor(Severity.HIGH, false, false),
                        "MEDIUM", daysFor(Severity.MEDIUM, false, false),
                        "LOW", daysFor(Severity.LOW, false, false),
                        "INFO", daysFor(Severity.INFO, false, false)
                ),
                "CRITICAL", daysFor(Severity.CRITICAL, false, false),
                "HIGH", daysFor(Severity.HIGH, false, false),
                "CRITICAL_PUBLIC", daysFor(Severity.CRITICAL, true, false),
                "CRITICAL_KEV", daysFor(Severity.CRITICAL, false, true)
        );
    }

    public void apply(FindingEntity f, FindingDraft draft) {
        if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) {
            f.setSlaBreached(false);
            return;
        }
        Instant first = f.getFirstSeen() == null ? Instant.now() : f.getFirstSeen();
        int days = resolveDays(f.getSeverity(), f.getExposure(), f.isKev() || (draft != null && draft.isKev()));
        Instant due = first.plus(days, ChronoUnit.DAYS);
        f.setSlaDueAt(due);
        boolean wasBreached = f.isSlaBreached();
        boolean breached = Instant.now().isAfter(due);
        f.setSlaBreached(breached);
        if (breached && !wasBreached) {
            try {
                webhookService.notifySlaBreached(
                        f.getId() == null ? null : f.getId().toString(),
                        f.getTitle(),
                        f.getSeverity() == null ? null : f.getSeverity().name(),
                        f.getFingerprint());
            } catch (Exception ignored) {
            }
        }
    }

    public Map<String, Object> dashboard() {
        List<FindingEntity> top = findingRepository.findTop200ByOrderByRiskScoreDesc();
        List<Map<String, Object>> overdue = new ArrayList<>();
        List<Map<String, Object>> dueSoon = new ArrayList<>();
        Instant now = Instant.now();
        Instant soon = now.plus(7, ChronoUnit.DAYS);
        int open = 0;
        for (FindingEntity f : top) {
            if (f.getStatus() != FindingStatus.OPEN) continue;
            open++;
            // Recompute breach for display if missing
            if (f.getSlaDueAt() == null) {
                apply(f, null);
            }
            boolean breached = f.getSlaDueAt() != null && now.isAfter(f.getSlaDueAt());
            f.setSlaBreached(breached);
            Map<String, Object> row = row(f);
            if (breached) overdue.add(row);
            else if (f.getSlaDueAt() != null && f.getSlaDueAt().isBefore(soon)) dueSoon.add(row);
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("openSampled", open);
        m.put("overdue", overdue.size());
        m.put("dueSoon7d", dueSoon.size());
        m.put("overdueFindings", overdue.stream().limit(40).toList());
        m.put("dueSoonFindings", dueSoon.stream().limit(40).toList());
        m.put("policy", Map.of(
                "CRITICAL", daysFor(Severity.CRITICAL, false, false),
                "HIGH", daysFor(Severity.HIGH, false, false),
                "CRITICAL_PUBLIC", daysFor(Severity.CRITICAL, true, false),
                "CRITICAL_KEV", daysFor(Severity.CRITICAL, false, true)
        ));
        return m;
    }

    private int resolveDays(Severity sev, Exposure exposure, boolean kev) {
        boolean pub = exposure == Exposure.PUBLIC;
        if (kev) {
            Integer k = accelerator("kevDays", sev);
            if (k != null) return k;
        }
        if (pub) {
            Integer p = accelerator("publicDays", sev);
            if (p != null) return p;
        }
        return daysFor(sev, pub, kev);
    }

    private int daysFor(Severity sev, boolean pub, boolean kev) {
        JsonNode defaults = policy().path("defaults");
        String key = sev == null ? "MEDIUM" : sev.name();
        int base = defaults.path(key).asInt(90);
        if (kev) {
            Integer k = accelerator("kevDays", sev);
            if (k != null) return k;
        }
        if (pub) {
            Integer p = accelerator("publicDays", sev);
            if (p != null) return p;
        }
        return base;
    }

    private Integer accelerator(String section, Severity sev) {
        JsonNode n = policy().path("accelerators").path(section);
        if (n.isMissingNode() || sev == null) return null;
        JsonNode v = n.path(sev.name());
        return v.isMissingNode() ? null : v.asInt();
    }

    private JsonNode policy() {
        if (overridePolicy != null) return overridePolicy;
        if (policy != null) return policy;
        synchronized (this) {
            if (overridePolicy != null) return overridePolicy;
            if (policy != null) return policy;
            try (InputStream in = new ClassPathResource("sla/finding-sla.yaml").getInputStream()) {
                policy = yaml.readTree(in);
            } catch (Exception e) {
                policy = yaml.createObjectNode();
            }
            return policy;
        }
    }

    private Map<String, Object> row(FindingEntity f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", f.getId().toString());
        m.put("title", f.getTitle());
        m.put("severity", f.getSeverity() == null ? "" : f.getSeverity().name());
        m.put("riskScore", f.getRiskScore());
        m.put("slaDueAt", f.getSlaDueAt() == null ? null : f.getSlaDueAt().toString());
        m.put("slaBreached", f.isSlaBreached());
        m.put("exposure", f.getExposure() == null ? "" : f.getExposure().name());
        m.put("kev", f.isKev());
        return m;
    }
}
