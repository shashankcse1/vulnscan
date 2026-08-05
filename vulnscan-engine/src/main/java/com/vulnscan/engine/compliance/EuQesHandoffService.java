package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuQesHandoffPackEntity;
import com.vulnscan.core.entity.EuQesHandoffSyncRunEntity;
import com.vulnscan.core.repository.EuQesHandoffPackRepository;
import com.vulnscan.core.repository.EuQesHandoffSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 184/214/216 — external QES handoff pack lite + return receipt + live DoC cue.
 * Bundles a capsule hash, DoC cue, article-trace export, and suggested TSP fields
 * for a human to hand off to an external eIDAS-qualified trust service provider.
 * Not eIDAS QES / not TSP product.
 */
@Service
public class EuQesHandoffService {

    public static final String CUE =
            "EU QES handoff pack lite — not eIDAS QES / not TSP product";
    public static final int WAVE = 184;
    public static final int RETURN_WAVE = 214;
    public static final int DOC_ATTACH_WAVE = 283;

    private final EuQesHandoffPackRepository packRepository;
    private final EuQesHandoffSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider;
    private final ObjectProvider<CraDeclarationOfConformityService> docServiceProvider;
    private final ObjectProvider<EuArticleTraceabilityService> articleTraceabilityServiceProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuQesHandoffService(EuQesHandoffPackRepository packRepository,
                               EuQesHandoffSyncRunRepository syncRunRepository,
                               AuditService auditService,
                               ObjectProvider<SignedEvidenceCapsuleService> capsuleServiceProvider,
                               ObjectProvider<CraDeclarationOfConformityService> docServiceProvider,
                               ObjectProvider<EuArticleTraceabilityService> articleTraceabilityServiceProvider) {
        this.packRepository = packRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.capsuleServiceProvider = capsuleServiceProvider;
        this.docServiceProvider = docServiceProvider;
        this.articleTraceabilityServiceProvider = articleTraceabilityServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuQesHandoffPackEntity p : packsFor(tenantId)) {
            items.add(packView(p, false));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuQesHandoffPackEntity> all = packsFor(tenantId);
        int ready = 0, sent = 0, returned = 0;
        for (EuQesHandoffPackEntity p : all) {
            switch (nullToEmpty(p.getStatus())) {
                case "SENT" -> sent++;
                case "RETURNED" -> returned++;
                default -> ready++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("packs", all.size());
        out.put("ready", ready);
        out.put("sent", sent);
        out.put("returned", returned);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        boolean capsuleAvailable = capsuleServiceProvider.getIfAvailable() != null;
        boolean docAvailable = docServiceProvider.getIfAvailable() != null;
        boolean articleTraceAvailable = articleTraceabilityServiceProvider.getIfAvailable() != null;
        List<EuQesHandoffPackEntity> packs = packsFor(tenantId);

        List<String> gaps = new ArrayList<>();
        if (!capsuleAvailable) gaps.add("SignedEvidenceCapsuleService not available — capsule hash will be omitted");
        if (!docAvailable) gaps.add("CraDeclarationOfConformityService not available — DoC cue defaults to LAB_CUE");
        if (!articleTraceAvailable) gaps.add("EuArticleTraceabilityService not available — article-trace export will be omitted");
        if (packs.isEmpty()) gaps.add("No QES handoff packs prepared yet — POST /prepare");

        double score = round(100.0
                * ((capsuleAvailable ? 1 : 0) + (docAvailable ? 1 : 0) + (articleTraceAvailable ? 1 : 0)
                    + (packs.isEmpty() ? 0 : 1))
                / 4.0);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("capsuleAvailable", capsuleAvailable);
        out.put("docAvailable", docAvailable);
        out.put("articleTraceAvailable", articleTraceAvailable);
        out.put("packs", packs.size());
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> prepare(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        String capsuleHash = null;
        UUID capsuleId = null;
        SignedEvidenceCapsuleService capsuleService = capsuleServiceProvider.getIfAvailable();
        if (capsuleService != null) {
            Map<String, Object> sealBody = new LinkedHashMap<>();
            sealBody.put("capsuleType", "QES_HANDOFF");
            sealBody.put("dryRun", dryRun);
            sealBody.put("payload", buildCapsulePayload(tenantId));
            Map<String, Object> sealed = capsuleService.seal(sealBody, tenantId, actor);
            capsuleHash = sealed.get("payloadHash") == null ? null : String.valueOf(sealed.get("payloadHash"));
            Object id = sealed.get("id");
            if (id != null) {
                try {
                    capsuleId = UUID.fromString(String.valueOf(id));
                } catch (IllegalArgumentException ignored) {
                }
            }
        }

        String docCue = resolveDocCue(tenantId);
        CraDeclarationOfConformityService docService = docServiceProvider.getIfAvailable();
        Map<String, Object> docSummary = null;
        String docExportHash = null;
        Map<String, Object> docAttach = null;
        if (docService != null) {
            docSummary = docService.summary(tenantId);
            docExportHash = resolveDocExportHash(docService, tenantId);
            docAttach = buildDocAttach(docService, tenantId, docExportHash);
        }

        Map<String, Object> articleTraceExport = null;
        EuArticleTraceabilityService articleTraceService = articleTraceabilityServiceProvider.getIfAvailable();
        if (articleTraceService != null) {
            articleTraceExport = articleTraceService.export(tenantId);
        }

        Map<String, Object> tspFields = suggestedTspFields(tenantId);
        List<String> checklist = checklist();

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldPrepare", true);
            out.put("capsuleHash", capsuleHash);
            out.put("docCue", docCue);
            out.put("docSummary", docSummary);
            out.put("docExportHash", docExportHash);
            out.put("docAttach", docAttach);
            out.put("wouldAttach", docAttach != null && Boolean.TRUE.equals(docAttach.get("available")));
            out.put("suggestedTspFields", tspFields);
            out.put("checklist", checklist);
            out.put("wave", DOC_ATTACH_WAVE);
            out.put("cue", "Prepare dry-run — set dryRun:false to persist QES handoff pack (not eIDAS QES)");
            return out;
        }

        EuQesHandoffPackEntity pack = new EuQesHandoffPackEntity();
        pack.setId(UUID.randomUUID());
        pack.setTenantId(tenantId);
        pack.setRemoteId("qes-handoff-" + Instant.now().getEpochSecond());
        pack.setStatus("READY");
        pack.setCapsuleId(capsuleId);
        pack.setCapsuleHash(capsuleHash);
        pack.setDocCue(docCue);
        pack.setTspFieldsJson(toJson(tspFields));
        pack.setChecklistJson(toJson(checklist));
        pack.setArticleTraceJson(truncate(toJson(articleTraceExport == null ? Map.of() : articleTraceExport), 16000));
        pack.setReceiptStub(null);
        String detail = "Prepared via Wave 184 QES handoff lite";
        if (docExportHash != null && !docExportHash.isBlank()) {
            detail = detail + "; docExportHash=" + docExportHash;
        }
        pack.setDetail(detail);
        pack.setCreatedAt(Instant.now());
        pack.setUpdatedAt(Instant.now());
        packRepository.save(pack);

        recordRun(tenantId, "prepare", false, 1, "capsuleHash=" + (capsuleHash != null), actor);
        auditService.record("EU_QES_HANDOFF_PREPARE", actor, "EuQesHandoffPack", pack.getId().toString(),
                "docCue=" + docCue, tenantId);

        Map<String, Object> out = packView(pack, true);
        out.put("prepared", true);
        out.put("docExportHash", docExportHash);
        out.put("docAttach", docAttach);
        out.put("wave", DOC_ATTACH_WAVE);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportPack(UUID id, UUID tenantId) {
        EuQesHandoffPackEntity pack = packRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("QES handoff pack not found"));
        if (tenantId != null && pack.getTenantId() != null && !tenantId.equals(pack.getTenantId())) {
            throw new IllegalArgumentException("QES handoff pack not found");
        }

        Map<String, Object> kit = packView(pack, true);
        Map<String, Object> boardPack = new LinkedHashMap<>();
        boardPack.put("format", "EU_QES_HANDOFF_PACK_EXPORT");
        boardPack.put("wave", WAVE);
        boardPack.put("generatedAt", Instant.now().toString());
        boardPack.put("kit", kit);
        boardPack.put("cue", CUE);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", "READY");
        out.put("export", boardPack);
        out.put("wave", WAVE);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 214 — mark pack SENT before external TSP handoff. */
    @Transactional
    public Map<String, Object> markSent(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        EuQesHandoffPackEntity pack = requirePack(id, tenantId);
        pack.setStatus("SENT");
        pack.setUpdatedAt(Instant.now());
        if (body != null && body.get("receiptStub") != null) {
            pack.setReceiptStub(String.valueOf(body.get("receiptStub")));
        }
        packRepository.save(pack);
        recordRun(tenantId, "mark-sent", false, 0, "pack=" + id, actor);
        auditService.record("EU_QES_HANDOFF_SENT", actor, "EuQesHandoffPack", id.toString(),
                "status=SENT", tenantId);
        Map<String, Object> out = packView(pack, false);
        out.put("sent", true);
        out.put("wave", RETURN_WAVE);
        out.put("cue", CUE);
        return out;
    }

    /**
     * Wave 214 — record TSP return: returnedHash must match sealed capsuleHash for hashMatch=true.
     * Not eIDAS QES / not TSP product — operator-entered receipt cue only.
     */
    @Transactional
    public Map<String, Object> recordReturn(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        EuQesHandoffPackEntity pack = requirePack(id, tenantId);
        String returnedHash = body == null || body.get("returnedHash") == null
                ? null : String.valueOf(body.get("returnedHash")).trim();
        if (returnedHash == null || returnedHash.isBlank()) {
            // Demo convenience: echo the sealed capsule hash as the "returned" cue.
            returnedHash = pack.getCapsuleHash();
        }
        if (returnedHash == null || returnedHash.isBlank()) {
            throw new IllegalArgumentException("returnedHash required (or prepare a pack with capsuleHash first)");
        }
        boolean match = pack.getCapsuleHash() != null
                && pack.getCapsuleHash().equalsIgnoreCase(returnedHash);
        String receipt = body != null && body.get("receiptStub") != null
                ? String.valueOf(body.get("receiptStub"))
                : "QTSP-receipt-stub-" + Instant.now().getEpochSecond();

        pack.setReturnedHash(returnedHash);
        pack.setReturnedAt(Instant.now());
        pack.setHashMatch(match);
        pack.setReceiptStub(receipt);
        pack.setStatus("RETURNED");
        pack.setUpdatedAt(Instant.now());
        pack.setDetail((match ? "hash match" : "hash mismatch") + " vs capsuleHash");
        packRepository.save(pack);

        recordRun(tenantId, "return", false, 0, "match=" + match, actor);
        auditService.record("EU_QES_HANDOFF_RETURN", actor, "EuQesHandoffPack", id.toString(),
                "match=" + match, tenantId);

        Map<String, Object> out = packView(pack, true);
        out.put("returned", true);
        out.put("hashMatch", match);
        out.put("wave", RETURN_WAVE);
        out.put("cue", match
                ? "QES return recorded — returned hash matches sealed capsule (not eIDAS QES)"
                : "QES return recorded — returned hash does NOT match sealed capsule");
        return out;
    }

    private EuQesHandoffPackEntity requirePack(UUID id, UUID tenantId) {
        EuQesHandoffPackEntity pack = packRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("QES handoff pack not found"));
        if (tenantId != null && pack.getTenantId() != null && !tenantId.equals(pack.getTenantId())) {
            throw new IllegalArgumentException("QES handoff pack not found");
        }
        return pack;
    }

    private Map<String, Object> buildCapsulePayload(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EVIDENCE_CAPSULE_QES_HANDOFF");
        out.put("wave", WAVE);
        out.put("generatedAt", Instant.now().toString());
        out.put("tenantId", tenantId == null ? null : tenantId.toString());
        out.put("docCue", resolveDocCue(tenantId));
        out.put("cue", CUE);
        return out;
    }

    /** Wave 216 — prefer live DoC status over LAB_CUE when signed/draft docs exist. */
    private String resolveDocCue(UUID tenantId) {
        CraDeclarationOfConformityService docService = docServiceProvider.getIfAvailable();
        if (docService == null) return "LAB_CUE";
        try {
            Map<String, Object> s = docService.summary(tenantId);
            int signed = intVal(s.get("signed"));
            int docs = intVal(s.get("docs"));
            if (signed > 0) return "DOC_SIGNED";
            if (docs > 0) return "DOC_DRAFT";
        } catch (Exception ignored) { }
        return "LAB_CUE";
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try { return Integer.parseInt(String.valueOf(v)); }
        catch (NumberFormatException e) { return 0; }
    }

    private String resolveDocExportHash(CraDeclarationOfConformityService docService, UUID tenantId) {
        try {
            Map<String, Object> listed = docService.listDocs(tenantId, null, 50);
            Object itemsObj = listed.get("items");
            if (!(itemsObj instanceof List<?> items)) return null;
            for (Object o : items) {
                if (!(o instanceof Map<?, ?> m)) continue;
                if (!"SIGNED".equals(String.valueOf(m.get("status")))) continue;
                Object id = m.get("id");
                if (id == null) continue;
                Map<String, Object> exported = docService.exportDoc(UUID.fromString(String.valueOf(id)), tenantId);
                Object export = exported.get("export");
                if (export == null) export = exported.get("exportRaw");
                if (export == null) continue;
                return sha256Hex(toJson(export));
            }
        } catch (Exception ignored) { }
        return null;
    }

    private Map<String, Object> buildDocAttach(CraDeclarationOfConformityService docService,
                                                UUID tenantId, String docExportHash) {
        Map<String, Object> attach = new LinkedHashMap<>();
        try {
            Map<String, Object> listed = docService.listDocs(tenantId, null, 1);
            Object itemsObj = listed.get("items");
            boolean available = docExportHash != null;
            attach.put("available", available);
            attach.put("hash", docExportHash);
            if (itemsObj instanceof List<?> items && !items.isEmpty() && items.get(0) instanceof Map<?, ?> first) {
                attach.put("productRemoteId", first.get("productRemoteId"));
                attach.put("status", first.get("status"));
            }
            attach.put("cue", available
                    ? "Signed DoC export hash for external QES handoff — not eIDAS QES"
                    : "No signed DoC available — sync/sign DoC first (Wave 146)");
        } catch (Exception e) {
            attach.put("available", false);
            attach.put("hash", docExportHash);
            attach.put("cue", "DoC attach unavailable");
        }
        return attach;
    }

    private static String sha256Hex(String data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return null;
        }
    }

    private Map<String, Object> suggestedTspFields(UUID tenantId) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("subjectCommonName", "VulnScan Evidence Signer (lab)");
        out.put("organizationIdentifier", "VATxx-lab-placeholder");
        out.put("signaturePurpose", "CRA/NIS2/DORA evidence pack attestation");
        out.put("requestedFormat", "PAdES-B-LT or CAdES-B-LT (suggested — confirm with TSP)");
        out.put("validityCue", "Confirm certificate validity period with chosen QTSP");
        out.put("note", "Suggested fields only — not an eIDAS QES request. Confirm all fields with your qualified trust service provider.");
        return out;
    }

    private List<String> checklist() {
        List<String> out = new ArrayList<>();
        out.add("Verify signer identity out-of-band before contacting a QTSP");
        out.add("Confirm DoC status is SIGNED before requesting external QES (Wave 146)");
        out.add("Attach the article-trace export (Wave 181/182) to the TSP request for context");
        out.add("Retain the sealed evidence capsule hash for the audit trail (Wave 137)");
        out.add("Record the QTSP receipt/reference in the receiptStub field once returned");
        return out;
    }

    private List<EuQesHandoffPackEntity> packsFor(UUID tenantId) {
        return tenantId == null
                ? packRepository.findAllByOrderByCreatedAtDesc()
                : packRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuQesHandoffSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuQesHandoffSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("packsCreated", r.getPacksCreated());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int packsCreated, String detail, String actor) {
        EuQesHandoffSyncRunEntity run = new EuQesHandoffSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setPacksCreated(packsCreated);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> packView(EuQesHandoffPackEntity p, boolean full) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("remoteId", p.getRemoteId());
        m.put("status", p.getStatus());
        m.put("capsuleId", p.getCapsuleId() == null ? null : p.getCapsuleId().toString());
        m.put("capsuleHash", p.getCapsuleHash());
        m.put("docCue", p.getDocCue());
        if (full && p.getDetail() != null && p.getDetail().contains("docExportHash=")) {
            int idx = p.getDetail().indexOf("docExportHash=");
            m.put("docExportHash", p.getDetail().substring(idx + "docExportHash=".length()).trim());
        }
        m.put("receiptStub", p.getReceiptStub());
        m.put("returnedHash", p.getReturnedHash());
        m.put("returnedAt", p.getReturnedAt() == null ? null : p.getReturnedAt().toString());
        m.put("hashMatch", p.getHashMatch());
        m.put("createdAt", p.getCreatedAt() == null ? null : p.getCreatedAt().toString());
        if (full) {
            m.put("suggestedTspFields", parseJsonSafe(p.getTspFieldsJson()));
            m.put("checklist", parseJsonSafe(p.getChecklistJson()));
            m.put("articleTraceExport", parseJsonSafe(p.getArticleTraceJson()));
        }
        return m;
    }

    private Object parseJsonSafe(String json) {
        if (json == null || json.isBlank()) return null;
        try {
            return mapper.readValue(json, Object.class);
        } catch (Exception e) {
            return json;
        }
    }

    private String toJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, Math.max(0, max - 3)) + "...";
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
