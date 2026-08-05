package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.CvdIntakeSubmissionEntity;
import com.vulnscan.core.repository.CvdIntakeSubmissionRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 162 — CVD reporter intake triage / abuse cues lite.
 * Deepens Wave 144 with lab-only SPAM/DUPLICATE heuristics — not captcha SaaS
 * / not HackerOne / not email MTA.
 */
@Service
public class CvdIntakeTriageService {

    public static final String CUE =
            "CVD intake triage lite — not captcha SaaS / not HackerOne / not email MTA";

    private static final Set<String> DISPOSABLE_EMAIL_PREFIXES = Set.of(
            "spam+", "abuse+", "noreply+", "throwaway+", "tempmail+");

    private final CvdIntakeSubmissionRepository submissionRepository;
    private final AuditService auditService;

    public CvdIntakeTriageService(CvdIntakeSubmissionRepository submissionRepository,
                                    AuditService auditService) {
        this.submissionRepository = submissionRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CvdIntakeSubmissionEntity> all = submissionsFor(tenantId);
        int pending = 0, spam = 0, duplicate = 0, clean = 0;
        for (CvdIntakeSubmissionEntity s : all) {
            String ts = normalizeTriage(s.getTriageStatus());
            switch (ts) {
                case "SPAM" -> spam++;
                case "DUPLICATE" -> duplicate++;
                case "CLEAN" -> clean++;
                default -> pending++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("pending", pending);
        out.put("spam", spam);
        out.put("duplicate", duplicate);
        out.put("clean", clean);
        out.put("wave", 162);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));

        List<CvdIntakeSubmissionEntity> all = submissionsFor(tenantId);
        Map<String, List<CvdIntakeSubmissionEntity>> byTitleKey = new HashMap<>();
        for (CvdIntakeSubmissionEntity s : all) {
            byTitleKey.computeIfAbsent(titleKey(s.getTitle()), k -> new ArrayList<>()).add(s);
        }

        int spamMarked = 0, duplicateMarked = 0, cleanMarked = 0;
        List<Map<String, Object>> actions = new ArrayList<>();

        for (CvdIntakeSubmissionEntity s : all) {
            if ("SPAM".equalsIgnoreCase(s.getStatus()) || "ACCEPTED".equalsIgnoreCase(s.getStatus())) {
                continue;
            }
            String cue = null;
            String triage = null;

            if (isEmptyDetail(s.getDetail())) {
                triage = "SPAM";
                cue = "Empty description — lab SPAM cue";
            } else if (isDisposableEmailHash(s.getReporterEmailHash(), s.getRemoteId())) {
                triage = "SPAM";
                cue = "Disposable email hash pattern (lab-only)";
            } else if (isSpamTitle(s.getTitle())) {
                triage = "SPAM";
                cue = "Title matches lab spam pattern";
            } else if (isDuplicate(s, byTitleKey.get(titleKey(s.getTitle())))) {
                triage = "DUPLICATE";
                cue = "Title similarity to prior submission (lab cue)";
            } else {
                triage = "CLEAN";
                cue = "Passed lab triage heuristics";
            }

            Map<String, Object> action = new LinkedHashMap<>();
            action.put("id", s.getId().toString());
            action.put("remoteId", s.getRemoteId());
            action.put("wouldTriageStatus", triage);
            action.put("wouldTriageCue", cue);
            actions.add(action);

            if (!dryRun) {
                s.setTriageStatus(triage);
                s.setTriageCue(cue);
                if ("SPAM".equals(triage)) {
                    s.setStatus("SPAM");
                    spamMarked++;
                } else if ("DUPLICATE".equals(triage)) {
                    duplicateMarked++;
                } else {
                    cleanMarked++;
                }
                submissionRepository.save(s);
            } else {
                if ("SPAM".equals(triage)) spamMarked++;
                else if ("DUPLICATE".equals(triage)) duplicateMarked++;
                else cleanMarked++;
            }
        }

        if (!dryRun) {
            auditService.record("CVD_INTAKE_TRIAGE_EVAL", actor, "CvdIntakeSubmission", null,
                    "spam=" + spamMarked + " duplicate=" + duplicateMarked + " clean=" + cleanMarked, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("evaluated", all.size());
        out.put("spamMarked", spamMarked);
        out.put("duplicateMarked", duplicateMarked);
        out.put("cleanMarked", cleanMarked);
        out.put("actions", actions.size() > 20 ? actions.subList(0, 20) : actions);
        out.put("wave", 162);
        out.put("cue", dryRun ? "Evaluate dry-run — set dryRun:false to persist triage cues" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> markSpam(UUID id, UUID tenantId, String actor) {
        CvdIntakeSubmissionEntity s = requireSubmission(id, tenantId);
        s.setStatus("SPAM");
        s.setTriageStatus("SPAM");
        s.setTriageCue("Manually marked SPAM by operator");
        submissionRepository.save(s);
        auditService.record("CVD_INTAKE_SPAM", actor, "CvdIntakeSubmission", s.getId().toString(),
                "status=SPAM", tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("spam", true);
        out.put("submission", submissionView(s));
        out.put("wave", 162);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> unspam(UUID id, UUID tenantId, String actor) {
        CvdIntakeSubmissionEntity s = requireSubmission(id, tenantId);
        s.setStatus("RECEIVED");
        s.setTriageStatus("PENDING");
        s.setTriageCue("Unspammed by operator — pending re-triage");
        submissionRepository.save(s);
        auditService.record("CVD_INTAKE_UNSPAM", actor, "CvdIntakeSubmission", s.getId().toString(),
                "status=RECEIVED", tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("unspam", true);
        out.put("submission", submissionView(s));
        out.put("wave", 162);
        out.put("cue", CUE);
        return out;
    }

    private boolean isEmptyDetail(String detail) {
        return detail == null || detail.isBlank();
    }

    private boolean isSpamTitle(String title) {
        if (title == null) return true;
        String t = title.toLowerCase(Locale.ROOT);
        return t.contains("click here") || t.contains("viagra") || t.contains("lottery");
    }

    private boolean isDisposableEmailHash(String hash, String remoteId) {
        if (hash == null || hash.isBlank()) return false;
        for (String prefix : DISPOSABLE_EMAIL_PREFIXES) {
            String candidate = prefix + (remoteId == null ? "x" : remoteId) + "@mailinator.lab";
            String expected = CvdReporterIntakeService.hashReporterEmail(candidate);
            if (hash.equals(expected)) return true;
        }
        return false;
    }

    private boolean isDuplicate(CvdIntakeSubmissionEntity current, List<CvdIntakeSubmissionEntity> group) {
        if (group == null || group.size() < 2) return false;
        for (CvdIntakeSubmissionEntity other : group) {
            if (other.getId().equals(current.getId())) continue;
            if (other.getCreatedAt() != null && current.getCreatedAt() != null
                    && other.getCreatedAt().isBefore(current.getCreatedAt())) {
                return titleSimilarity(current.getTitle(), other.getTitle()) >= 0.85;
            }
        }
        return false;
    }

    private static String titleKey(String title) {
        if (title == null) return "";
        return title.trim().toLowerCase(Locale.ROOT).replaceAll("\\s+", " ");
    }

    private static double titleSimilarity(String a, String b) {
        if (a == null || b == null) return 0;
        String na = titleKey(a);
        String nb = titleKey(b);
        if (na.equals(nb)) return 1.0;
        Set<String> wa = new HashSet<>(List.of(na.split(" ")));
        Set<String> wb = new HashSet<>(List.of(nb.split(" ")));
        if (wa.isEmpty() || wb.isEmpty()) return 0;
        int inter = 0;
        for (String w : wa) if (wb.contains(w)) inter++;
        return (2.0 * inter) / (wa.size() + wb.size());
    }

    private static String normalizeTriage(String ts) {
        return ts == null || ts.isBlank() ? "PENDING" : ts.trim().toUpperCase(Locale.ROOT);
    }

    private CvdIntakeSubmissionEntity requireSubmission(UUID id, UUID tenantId) {
        CvdIntakeSubmissionEntity entity = submissionRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Submission not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("Submission not found");
        }
        return entity;
    }

    private List<CvdIntakeSubmissionEntity> submissionsFor(UUID tenantId) {
        if (tenantId == null) return submissionRepository.findAllByOrderByCreatedAtDesc();
        List<CvdIntakeSubmissionEntity> t = submissionRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return submissionRepository.findAllByOrderByCreatedAtDesc();
    }

    private Map<String, Object> submissionView(CvdIntakeSubmissionEntity s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId().toString());
        m.put("remoteId", s.getRemoteId());
        m.put("title", s.getTitle());
        m.put("status", s.getStatus());
        m.put("triageStatus", s.getTriageStatus());
        m.put("triageCue", s.getTriageCue());
        m.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
        return m;
    }
}
