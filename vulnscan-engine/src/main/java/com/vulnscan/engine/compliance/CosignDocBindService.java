package com.vulnscan.engine.compliance;

import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.external.CosignCatalogSyncService;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 299 — Cosign attest bind → DoC/capsule cue.
 * Lab stub hash when cosign unavailable — not Sigstore Rekor / not eIDAS.
 */
@Service
public class CosignDocBindService {

    public static final String CUE =
            "Cosign DoC bind lite — provenance hash cue; not Sigstore Rekor transparency / not eIDAS";

    private final ProcessRunner processRunner;
    private final CosignCatalogSyncService cosignCatalogSync;
    private final ObjectProvider<CraDeclarationOfConformityService> docServiceProvider;
    private final ObjectProvider<EuQesHandoffService> qesServiceProvider;
    private final AuditService auditService;

    public CosignDocBindService(ProcessRunner processRunner,
                                CosignCatalogSyncService cosignCatalogSync,
                                ObjectProvider<CraDeclarationOfConformityService> docServiceProvider,
                                ObjectProvider<EuQesHandoffService> qesServiceProvider,
                                AuditService auditService) {
        this.processRunner = processRunner;
        this.cosignCatalogSync = cosignCatalogSync;
        this.docServiceProvider = docServiceProvider;
        this.qesServiceProvider = qesServiceProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> bind(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || (body.get("imageRef") == null && body.get("digest") == null)) {
            throw new IllegalArgumentException("imageRef or digest is required");
        }
        boolean dryRun = body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String imageRef = body.get("imageRef") == null
                ? String.valueOf(body.get("digest")) : String.valueOf(body.get("imageRef")).trim();
        boolean verifyRequested = body.get("verify") == null
                || Boolean.parseBoolean(String.valueOf(body.get("verify")));

        Map<String, Object> verifyResult = verifyRequested ? tryCosignVerify(imageRef) : stubVerify(imageRef);
        String provenanceHash = computeProvenanceHash(imageRef, verifyResult);
        boolean cosignVerified = Boolean.TRUE.equals(verifyResult.get("verified"));

        Map<String, Object> docAttach = attachToDoc(tenantId, provenanceHash, cosignVerified, imageRef);
        Map<String, Object> qesAttach = attachToQes(tenantId, provenanceHash, cosignVerified);

        if (!dryRun) {
            auditService.record("COSIGN_DOC_BIND", actor, "CosignDocBind", imageRef,
                    "verified=" + cosignVerified + " hash=" + provenanceHash.substring(0, 12), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("imageRef", imageRef);
        out.put("provenanceHash", provenanceHash);
        out.put("cosignVerified", cosignVerified);
        out.put("verify", verifyResult);
        out.put("docAttach", docAttach);
        out.put("qesAttach", qesAttach);
        out.put("cosignCatalogCue", cosignCatalogSync.summary(tenantId));
        out.put("wave", 299);
        out.put("cue", CUE);
        return out;
    }

    private Map<String, Object> tryCosignVerify(String imageRef) {
        if (!processRunner.commandExists("cosign")) {
            return stubVerify(imageRef);
        }
        var outcome = processRunner.run(
                List.of("cosign", "verify", imageRef, "--certificate-identity-regexp=.*", "--certificate-oidc-issuer-regexp=.*"),
                20);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("mode", "cosign-binary");
        result.put("verified", outcome.success());
        result.put("exitCode", outcome.exitCode());
        if (!outcome.success()) {
            result.put("reason", "cosign verify failed — lab stub hash fallback");
            result.putAll(stubVerify(imageRef));
            result.put("mode", "stub-fallback");
        }
        return result;
    }

    private static Map<String, Object> stubVerify(String imageRef) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("mode", "lab-stub");
        result.put("verified", false);
        result.put("reason", "cosign binary unavailable or dry cue — lab stub hash only");
        result.put("imageRef", imageRef);
        return result;
    }

    private static String computeProvenanceHash(String imageRef, Map<String, Object> verifyResult) {
        try {
            String payload = imageRef + "|" + verifyResult.get("mode") + "|" + Instant.now().toEpochMilli();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(payload.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (Exception e) {
            return "stub-" + Math.abs(imageRef.hashCode());
        }
    }

    private Map<String, Object> attachToDoc(UUID tenantId, String provenanceHash,
                                             boolean cosignVerified, String imageRef) {
        CraDeclarationOfConformityService docSvc = docServiceProvider.getIfAvailable();
        Map<String, Object> attach = new LinkedHashMap<>();
        attach.put("provenanceHash", provenanceHash);
        attach.put("cosignVerified", cosignVerified);
        attach.put("imageRef", imageRef);
        attach.put("attachedAt", Instant.now().toString());
        if (docSvc != null) {
            Map<String, Object> summary = docSvc.summary(tenantId);
            attach.put("docSummary", summary);
            attach.put("docCount", summary.get("docs"));
        }
        return attach;
    }

    private Map<String, Object> attachToQes(UUID tenantId, String provenanceHash, boolean cosignVerified) {
        EuQesHandoffService qesSvc = qesServiceProvider.getIfAvailable();
        Map<String, Object> attach = new LinkedHashMap<>();
        attach.put("provenanceHash", provenanceHash);
        attach.put("cosignVerified", cosignVerified);
        if (qesSvc != null) {
            attach.put("qesAvailable", true);
        } else {
            attach.put("qesAvailable", false);
        }
        return attach;
    }
}
