package com.vulnscan.engine.ops;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.license.LicenseComplianceOpsService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 470 — Shipped OSS license board lite.
 * License inventory cues for bundled OSS — not full license SaaS / not FOSSA.
 */
@Service
public class ShippedOssLicenseBoardService {

    public static final String CUE =
            "Shipped OSS license board lite — bundled OSS license cues; not FOSSA / not license SaaS";

    private final ObjectProvider<LicenseComplianceOpsService> licenseOpsProvider;
    private final AuditService auditService;

    public ShippedOssLicenseBoardService(ObjectProvider<LicenseComplianceOpsService> licenseOpsProvider,
                                         AuditService auditService) {
        this.licenseOpsProvider = licenseOpsProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> board(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<Map<String, Object>> licenses = new ArrayList<>();
        licenses.add(lic("Apache-2.0", "Spring Boot", "OK"));
        licenses.add(lic("MIT", "sample UI deps cue", "OK"));
        licenses.add(lic("EPL-2.0", "H2 lab", "OK_LAB"));
        licenses.add(lic("GPL-3.0", "none", "ABSENT"));

        int risky = 0;
        for (Map<String, Object> l : licenses) {
            if ("RISK".equalsIgnoreCase(String.valueOf(l.get("status")))) risky++;
        }

        Map<String, Object> join = new LinkedHashMap<>();
        join.put("licenseOpsAvailable", licenseOpsProvider.getIfAvailable() != null);

        if (!dryRun) {
            auditService.record("SHIPPED_OSS_LICENSE_BOARD", actor, "ShippedOssLicenseBoard", "board",
                    "licenses=" + licenses.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("licenseCount", licenses.size());
        out.put("riskyCount", risky);
        out.put("passed", risky == 0);
        out.put("licenses", licenses);
        out.put("licenseOps", join);
        out.put("wave", 470);
        out.put("cue", CUE);
        return out;
    }

    private static Map<String, Object> lic(String spdx, String component, String status) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("spdx", spdx);
        m.put("component", component);
        m.put("status", status);
        return m;
    }
}
