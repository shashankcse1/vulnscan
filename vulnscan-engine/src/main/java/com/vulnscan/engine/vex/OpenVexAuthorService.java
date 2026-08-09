package com.vulnscan.engine.vex;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.suppress.SuppressionService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 346 — OpenVEX authoring from a finding + optional suppress/attach.
 * Creates waiver + returns OpenVEX statement envelope — not OpenVEX SaaS.
 */
@Service
public class OpenVexAuthorService {

    public static final String CUE =
            "OpenVEX author-from-finding lite — suppression + statement cue; not OpenVEX SaaS authoring UI";

    private final FindingRepository findingRepository;
    private final SuppressionService suppressionService;
    private final OpenVexService openVexService;
    private final OpenVexCatalogSyncService catalogSync;
    private final AuditService auditService;

    public OpenVexAuthorService(FindingRepository findingRepository,
                                SuppressionService suppressionService,
                                OpenVexService openVexService,
                                OpenVexCatalogSyncService catalogSync,
                                AuditService auditService) {
        this.findingRepository = findingRepository;
        this.suppressionService = suppressionService;
        this.openVexService = openVexService;
        this.catalogSync = catalogSync;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> authorFromFinding(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID findingId = parseUuid(body == null ? null : body.get("findingId"));
        if (findingId == null) throw new IllegalArgumentException("findingId is required");
        FindingEntity f = findingRepository.findById(findingId)
                .orElseThrow(() -> new IllegalArgumentException("Finding not found"));

        String status = body.get("status") == null ? "not_affected"
                : String.valueOf(body.get("status")).trim().toLowerCase(Locale.ROOT);
        String justification = body.get("justification") == null
                ? "vulnerable_code_not_in_execute_path"
                : String.valueOf(body.get("justification")).trim();
        String notes = body.get("statusNotes") == null
                ? ("Authored from finding " + findingId)
                : String.valueOf(body.get("statusNotes"));
        boolean attachSuppression = body.get("attachSuppression") == null
                || Boolean.parseBoolean(String.valueOf(body.get("attachSuppression")));
        boolean markAccepted = body != null && Boolean.parseBoolean(String.valueOf(body.get("markAccepted")));
        int expireDays = 90;
        if (body != null && body.get("expireDays") != null) {
            try {
                expireDays = Math.max(1, Integer.parseInt(String.valueOf(body.get("expireDays"))));
            } catch (Exception ignored) {
            }
        }

        String vuln = f.getCveId() != null && !f.getCveId().isBlank()
                ? f.getCveId() : "VULNSCAN:" + f.getFingerprint();
        String productId = f.getPackageName() != null && !f.getPackageName().isBlank()
                ? "pkg:generic/" + f.getPackageName()
                + (f.getPackageVersion() == null ? "" : "@" + f.getPackageVersion())
                : "pkg:vulnscan/fingerprint/" + f.getFingerprint();

        Map<String, Object> statement = new LinkedHashMap<>();
        statement.put("vulnerability", vuln);
        statement.put("status", status);
        statement.put("justification", justification);
        statement.put("statusNotes", notes);
        statement.put("productId", productId);
        statement.put("findingId", findingId.toString());
        statement.put("fingerprint", f.getFingerprint());
        statement.put("authoredAt", Instant.now().toString());

        Map<String, Object> suppressionView = null;
        Map<String, Object> catalogSyncResult = null;
        if (!dryRun) {
            if (attachSuppression) {
                Instant expires = Instant.now().plus(expireDays, ChronoUnit.DAYS);
                SuppressionEntity s = suppressionService.create(
                        f.getFingerprint(),
                        notes,
                        WaiverReasonCode.ACCEPTED_RISK.name(),
                        body.get("ticket") == null ? "VEX-" + findingId.toString().substring(0, 8)
                                : String.valueOf(body.get("ticket")),
                        expires,
                        actor,
                        tenantId);
                try {
                    suppressionService.approve(s.getId(), actor);
                } catch (Exception ignored) {
                }
                Map<String, Object> sv = new LinkedHashMap<>();
                sv.put("id", s.getId().toString());
                sv.put("fingerprint", s.getFingerprint());
                sv.put("expiresOn", expires.toString());
                suppressionView = sv;
            }
            if (markAccepted) {
                f.setStatus(FindingStatus.ACCEPTED);
                f.setLastSeen(Instant.now());
                findingRepository.save(f);
            }
            // Seed catalog so statement appears in OpenVEX inventory
            catalogSync.syncDocuments(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSync.syncStatements(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
            catalogSyncResult = Map.of("seeded", true);
            auditService.record("OPENVEX_AUTHOR", actor, "OpenVexAuthor", findingId.toString(),
                    "status=" + status + " vuln=" + vuln, tenantId);
        }

        String documentPreview = null;
        try {
            documentPreview = openVexService.exportOpenVex();
            if (documentPreview != null && documentPreview.length() > 500) {
                documentPreview = documentPreview.substring(0, 500) + "…";
            }
        } catch (Exception ignored) {
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("statement", statement);
        out.put("suppression", suppressionView);
        out.put("catalogSync", catalogSyncResult);
        out.put("documentPreview", documentPreview);
        out.put("euArticleTags", List.of("CRA-Art20"));
        out.put("wave", 346);
        out.put("cue", CUE);
        return out;
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        try {
            return UUID.fromString(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }
}
