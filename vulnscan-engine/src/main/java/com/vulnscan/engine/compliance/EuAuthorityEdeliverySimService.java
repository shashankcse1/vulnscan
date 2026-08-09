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

/**
 * Wave 428 — Authority eDelivery simulation dry-run lite.
 * AS4/eDelivery field cues — not live eDelivery / not ENISA / not national gateway.
 */
@Service
public class EuAuthorityEdeliverySimService {

    public static final String CUE =
            "Authority eDelivery sim lite — AS4 dry-run cues; not live eDelivery / not ENISA gateway";

    private final ObjectProvider<Nis2AuthorityNotificationPackService> authorityProvider;
    private final AuditService auditService;

    public EuAuthorityEdeliverySimService(ObjectProvider<Nis2AuthorityNotificationPackService> authorityProvider,
                                          AuditService auditService) {
        this.authorityProvider = authorityProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> simulate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String memberState = body != null && body.get("memberState") != null
                ? String.valueOf(body.get("memberState")).trim().toUpperCase(Locale.ROOT) : "DE";
        String packType = body != null && body.get("packType") != null
                ? String.valueOf(body.get("packType")) : "EARLY_WARNING";

        List<Map<String, Object>> checks = new ArrayList<>();
        checks.add(check("partyId", true, "C1 sender party-id cue"));
        checks.add(check("service", true, "NIS2 authority notification service"));
        checks.add(check("action", true, packType.toLowerCase(Locale.ROOT)));
        checks.add(check("payloadProfile", true, "application/xml + evidence zip cue"));
        checks.add(check("receipt", false, "return receipt deferred — dry-run only"));
        checks.add(check("liveGateway", false, "hard skip — not national eDelivery gateway"));

        int failed = 0;
        for (Map<String, Object> c : checks) {
            if (!Boolean.TRUE.equals(c.get("passed"))) failed++;
        }
        // liveGateway + receipt expected fails — still "sim passed" if core party/service ok
        boolean passed = Boolean.TRUE.equals(checks.get(0).get("passed"))
                && Boolean.TRUE.equals(checks.get(1).get("passed"));

        Map<String, Object> authority = new LinkedHashMap<>();
        authority.put("available", authorityProvider.getIfAvailable() != null);
        authority.put("memberState", memberState);

        if (!dryRun) {
            auditService.record("EU_AUTHORITY_EDELIVERY_SIM", actor, "EuAuthorityEdelivery",
                    memberState, "passed=" + passed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("memberState", memberState);
        out.put("packType", packType);
        out.put("passed", passed);
        out.put("failedChecks", failed);
        out.put("checks", checks);
        out.put("authority", authority);
        out.put("simulatedAt", Instant.now().toString());
        out.put("wave", 428);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> check(String id, boolean passed, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("passed", passed);
        m.put("detail", detail);
        return m;
    }
}
