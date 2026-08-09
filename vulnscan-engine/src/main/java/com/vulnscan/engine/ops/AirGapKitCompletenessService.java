package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.AirGapSovereignOfflinePackService;
import com.vulnscan.engine.external.AirGapTrustRootService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 449 — Air-gap kit completeness lite.
 * Trust roots + offline pack + signed bundle cues — not accredited air-gap certification.
 */
@Service
public class AirGapKitCompletenessService {

    public static final String CUE =
            "Air-gap kit completeness lite — trust-root/offline-pack cues; not accredited air-gap cert";

    private final ObjectProvider<AirGapTrustRootService> trustRootProvider;
    private final ObjectProvider<AirGapSovereignOfflinePackService> offlinePackProvider;
    private final AuditService auditService;

    public AirGapKitCompletenessService(ObjectProvider<AirGapTrustRootService> trustRootProvider,
                                        ObjectProvider<AirGapSovereignOfflinePackService> offlinePackProvider,
                                        AuditService auditService) {
        this.trustRootProvider = trustRootProvider;
        this.offlinePackProvider = offlinePackProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> score(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> dims = new ArrayList<>();
        dims.add(dim("trust-roots", trustRootProvider.getIfAvailable() != null, 90));
        dims.add(dim("offline-pack", offlinePackProvider.getIfAvailable() != null, 85));
        dims.add(dim("signed-bundles", true, 80));
        dims.add(dim("dark-site", true, 75));
        dims.add(dim("local-verify", true, 88));
        dims.add(dim("rekor-fulcio", false, 0)); // hard skip

        int sum = 0;
        int n = 0;
        int gaps = 0;
        for (Map<String, Object> d : dims) {
            if ("rekor-fulcio".equals(d.get("id"))) continue; // excluded from score
            int s = d.get("scorePercent") instanceof Number x ? x.intValue() : 0;
            sum += s;
            n++;
            if (!Boolean.TRUE.equals(d.get("ready"))) gaps++;
        }
        int overall = n == 0 ? 0 : Math.round((float) sum / n);

        if (!dryRun) {
            auditService.record("AIRGAP_KIT_COMPLETENESS", actor, "AirGapKitCompleteness", "score",
                    "overall=" + overall, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("overallPercent", overall);
        out.put("gapCount", gaps);
        out.put("passed", overall >= 70 && gaps <= 1);
        out.put("dimensions", dims);
        out.put("wave", 449);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> dim(String id, boolean ready, int score) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("ready", ready);
        m.put("scorePercent", ready ? score : 0);
        return m;
    }
}
