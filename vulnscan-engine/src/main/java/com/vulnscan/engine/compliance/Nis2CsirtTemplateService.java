package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 424 — NIS2 CSIRT notification templates lite.
 * Member-state CSIRT shell templates — not live CSIRT filing / not ENISA.
 */
@Service
public class Nis2CsirtTemplateService {

    public static final String CUE =
            "NIS2 CSIRT templates lite — Art.23 early-warning shells; not ENISA / not live CSIRT filing";

    private final ObjectProvider<Nis2AuthorityNotificationPackService> authorityProvider;
    private final AuditService auditService;

    public Nis2CsirtTemplateService(ObjectProvider<Nis2AuthorityNotificationPackService> authorityProvider,
                                    AuditService auditService) {
        this.authorityProvider = authorityProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> list(Map<String, Object> body, UUID tenantId) {
        String ms = body != null && body.get("memberState") != null
                ? String.valueOf(body.get("memberState")).trim().toUpperCase(Locale.ROOT) : null;
        List<Map<String, Object>> templates = seed();
        if (ms != null && !ms.isBlank()) {
            List<Map<String, Object>> filtered = new ArrayList<>();
            for (Map<String, Object> t : templates) {
                if (ms.equalsIgnoreCase(String.valueOf(t.get("memberState")))) filtered.add(t);
            }
            templates = filtered.isEmpty() ? templates : filtered;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", templates.size());
        out.put("templates", templates);
        out.put("authorityPackAvailable", authorityProvider.getIfAvailable() != null);
        out.put("wave", 424);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> render(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String templateId = body != null && body.get("templateId") != null
                ? String.valueOf(body.get("templateId")) : "csirt-de-early";
        Map<String, Object> tmpl = seed().stream()
                .filter(t -> templateId.equals(String.valueOf(t.get("id"))))
                .findFirst()
                .orElse(seed().get(0));

        Map<String, Object> rendered = new LinkedHashMap<>(tmpl);
        rendered.put("subject", "[" + tmpl.get("memberState") + "] NIS2 early-warning cue — " + tmpl.get("title"));
        rendered.put("bodyMarkdown", """
                # NIS2 Art.23 early-warning (lab)

                Entity: {{entityName}}
                Incident class: {{incidentClass}}
                First detection: {{detectedAt}}
                Impact summary: {{impact}}

                This is a **template cue** for competent-authority pack assembly — not live filing.
                """);
        rendered.put("placeholders", List.of("entityName", "incidentClass", "detectedAt", "impact"));

        if (!dryRun) {
            auditService.record("NIS2_CSIRT_TEMPLATE_RENDER", actor, "Nis2CsirtTemplate",
                    String.valueOf(tmpl.get("id")), "rendered", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("template", rendered);
        out.put("wave", 424);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(tmpl("csirt-de-early", "DE", "BSI early-warning shell", "EARLY_WARNING", "24h"));
        list.add(tmpl("csirt-fr-intermediate", "FR", "ANSSI intermediate shell", "INTERMEDIATE", "72h"));
        list.add(tmpl("csirt-nl-final", "NL", "NCSC-NL final shell", "FINAL", "30d"));
        return list;
    }

    private static Map<String, Object> tmpl(String id, String ms, String title, String kind, String sla) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("memberState", ms);
        m.put("title", title);
        m.put("kind", kind);
        m.put("slaHint", sla);
        m.put("article", "NIS2-Art.23");
        return m;
    }
}
