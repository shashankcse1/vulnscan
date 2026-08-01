package com.vulnscan.engine.program;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * CISO program operations: lifecycle status, bulk ownership.
 */
@Service
public class FindingProgramService {

    private static final Set<FindingStatus> ALLOWED = EnumSet.allOf(FindingStatus.class);

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FindingProgramService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional
    public FindingEntity setStatus(UUID id, FindingStatus status, String actor) {
        if (status == null || !ALLOWED.contains(status)) {
            throw new IllegalArgumentException("invalid status");
        }
        FindingEntity f = findingRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("finding not found"));
        FindingStatus prev = f.getStatus();
        f.setStatus(status);
        f.setLastSeen(Instant.now());
        findingRepository.save(f);
        auditService.record("FINDING_STATUS", actor, "Finding", id.toString(), prev + "→" + status);
        return f;
    }

    @Transactional
    public Map<String, Object> bulkAssign(List<UUID> ids, String assignee, String actor) {
        if (assignee == null || assignee.isBlank()) {
            throw new IllegalArgumentException("assignee is required");
        }
        if (ids == null || ids.isEmpty()) {
            throw new IllegalArgumentException("ids is required");
        }
        int updated = 0;
        List<String> missing = new ArrayList<>();
        for (UUID id : ids) {
            FindingEntity f = findingRepository.findById(id).orElse(null);
            if (f == null) {
                missing.add(id.toString());
                continue;
            }
            f.setAssignee(assignee.trim());
            f.setOwnerHint("bulk → " + assignee.trim());
            findingRepository.save(f);
            updated++;
        }
        auditService.record("FINDING_BULK_ASSIGN", actor, "Finding", String.valueOf(updated), assignee);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updated", updated);
        out.put("assignee", assignee.trim());
        out.put("missing", missing);
        return out;
    }

    @Transactional
    public int markStatusByFingerprint(String fingerprint, FindingStatus status, String actor) {
        if (fingerprint == null || fingerprint.isBlank() || status == null) return 0;
        int n = 0;
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (fingerprint.equals(f.getFingerprint()) && f.getStatus() == FindingStatus.OPEN) {
                f.setStatus(status);
                f.setLastSeen(Instant.now());
                findingRepository.save(f);
                n++;
            }
        }
        if (n > 0) {
            auditService.record("FINDING_STATUS_VIA_WAIVER", actor, "Finding", fingerprint, status + " count=" + n);
        }
        return n;
    }

    /** Wave 31 — DefectDojo-style bulk triage. */
    @Transactional
    public Map<String, Object> bulkStatus(List<UUID> ids, FindingStatus status, String actor) {
        if (status == null || !ALLOWED.contains(status)) {
            throw new IllegalArgumentException("invalid status");
        }
        if (ids == null || ids.isEmpty()) {
            throw new IllegalArgumentException("ids is required");
        }
        int updated = 0;
        List<String> missing = new ArrayList<>();
        for (UUID id : ids) {
            FindingEntity f = findingRepository.findById(id).orElse(null);
            if (f == null) {
                missing.add(id.toString());
                continue;
            }
            f.setStatus(status);
            f.setLastSeen(Instant.now());
            findingRepository.save(f);
            updated++;
        }
        auditService.record("FINDING_BULK_STATUS", actor, "Finding", String.valueOf(updated), status.name());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updated", updated);
        out.put("status", status.name());
        out.put("missing", missing);
        return out;
    }

    /**
     * Wave 43 — reopen closed findings (FIXED / ACCEPTED / FALSE_POSITIVE → OPEN).
     * Optional clearAssignee.
     */
    @Transactional
    public Map<String, Object> bulkReopen(List<UUID> ids, boolean clearAssignee, String actor) {
        if (ids == null || ids.isEmpty()) {
            throw new IllegalArgumentException("ids is required");
        }
        Set<FindingStatus> reopenable = EnumSet.of(
                FindingStatus.FIXED, FindingStatus.ACCEPTED, FindingStatus.FALSE_POSITIVE);
        int updated = 0;
        int skipped = 0;
        List<String> missing = new ArrayList<>();
        for (UUID id : ids) {
            FindingEntity f = findingRepository.findById(id).orElse(null);
            if (f == null) {
                missing.add(id.toString());
                continue;
            }
            FindingStatus st = f.getStatus() == null ? FindingStatus.OPEN : f.getStatus();
            if (st == FindingStatus.OPEN) {
                skipped++;
                continue;
            }
            if (!reopenable.contains(st)) {
                skipped++;
                continue;
            }
            f.setStatus(FindingStatus.OPEN);
            f.setLastSeen(Instant.now());
            if (clearAssignee) f.setAssignee(null);
            findingRepository.save(f);
            updated++;
        }
        auditService.record("FINDING_BULK_REOPEN", actor, "Finding", String.valueOf(updated),
                "clearAssignee=" + clearAssignee);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("updated", updated);
        out.put("skipped", skipped);
        out.put("missing", missing);
        out.put("status", "OPEN");
        out.put("cue", "Bulk reopen — FIXED/ACCEPTED/FALSE_POSITIVE → OPEN");
        return out;
    }

    /** Wave 31 — list duplicate open fingerprints across the top-200 risk feed. */
    public Map<String, Object> listDuplicates(int limit) {
        int cap = Math.max(1, Math.min(limit, 100));
        Map<String, List<FindingEntity>> groups = new LinkedHashMap<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
            if (f.getFingerprint() == null || f.getFingerprint().isBlank()) continue;
            groups.computeIfAbsent(f.getFingerprint(), k -> new ArrayList<>()).add(f);
        }
        List<Map<String, Object>> duplicates = new ArrayList<>();
        for (Map.Entry<String, List<FindingEntity>> e : groups.entrySet()) {
            if (e.getValue().size() < 2) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("fingerprint", e.getKey());
            row.put("count", e.getValue().size());
            row.put("title", e.getValue().get(0).getTitle());
            row.put("severity", e.getValue().get(0).getSeverity() == null
                    ? null : e.getValue().get(0).getSeverity().name());
            row.put("ids", e.getValue().stream().map(f -> f.getId().toString()).toList());
            duplicates.add(row);
            if (duplicates.size() >= cap) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", duplicates.size());
        out.put("duplicates", duplicates);
        out.put("cue", "Duplicate open fingerprints — merge to keep one canonical finding");
        return out;
    }

    /**
     * Wave 31 — keep one finding OPEN; mark other same-fingerprint opens as FIXED/FALSE_POSITIVE.
     */
    @Transactional
    public Map<String, Object> mergeDuplicates(String fingerprint, UUID keepId, FindingStatus othersStatus, String actor) {
        if (fingerprint == null || fingerprint.isBlank()) {
            throw new IllegalArgumentException("fingerprint is required");
        }
        FindingStatus dest = othersStatus == null ? FindingStatus.FIXED : othersStatus;
        if (dest == FindingStatus.OPEN) {
            throw new IllegalArgumentException("othersStatus cannot be OPEN");
        }
        List<FindingEntity> matches = findingRepository.findTop200ByOrderByRiskScoreDesc().stream()
                .filter(f -> fingerprint.equals(f.getFingerprint()))
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .toList();
        if (matches.isEmpty()) {
            throw new IllegalArgumentException("No open findings for fingerprint");
        }
        FindingEntity keep = keepId == null ? matches.get(0)
                : matches.stream().filter(f -> keepId.equals(f.getId())).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("keepId not in open duplicate set"));
        int merged = 0;
        List<String> closed = new ArrayList<>();
        for (FindingEntity f : matches) {
            if (f.getId().equals(keep.getId())) continue;
            f.setStatus(dest);
            f.setLastSeen(Instant.now());
            findingRepository.save(f);
            closed.add(f.getId().toString());
            merged++;
        }
        if (keep.getStatus() != FindingStatus.OPEN) {
            keep.setStatus(FindingStatus.OPEN);
            findingRepository.save(keep);
        }
        auditService.record("FINDING_MERGE", actor, "Finding", keep.getId().toString(),
                "fingerprint=" + fingerprint + " merged=" + merged + " → " + dest);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("fingerprint", fingerprint);
        out.put("keepId", keep.getId().toString());
        out.put("merged", merged);
        out.put("closedIds", closed);
        out.put("othersStatus", dest.name());
        out.put("cue", "Duplicate fingerprint merge — canonical finding kept OPEN");
        return out;
    }

    /** Wave 31 — cross-scan findings CSV. */
    public String exportCsv(String severity, String status, int limit) {
        int cap = Math.max(1, Math.min(limit, 2000));
        FindingStatus statusFilter = null;
        if (status != null && !status.isBlank()) {
            statusFilter = FindingStatus.valueOf(status.trim().toUpperCase(Locale.ROOT));
        }
        String sev = severity == null || severity.isBlank() ? null : severity.trim().toUpperCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder();
        // Wave 45 — include license + EPSS + KEV columns for ASPM/export parity
        sb.append("id,scanJobId,severity,category,title,location,cveId,packageName,packageVersion,riskScore,status,fingerprint,assignee,license,epss,kev\n");
        int n = 0;
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (statusFilter != null && f.getStatus() != statusFilter) continue;
            if (sev != null && (f.getSeverity() == null || !sev.equals(f.getSeverity().name()))) continue;
            sb.append(csv(f.getId().toString())).append(',')
                    .append(csv(f.getScanJob() == null || f.getScanJob().getId() == null
                            ? "" : f.getScanJob().getId().toString())).append(',')
                    .append(csv(f.getSeverity() == null ? "" : f.getSeverity().name())).append(',')
                    .append(csv(f.getCategory() == null ? "" : f.getCategory().name())).append(',')
                    .append(csv(f.getTitle())).append(',')
                    .append(csv(f.getLocation())).append(',')
                    .append(csv(f.getCveId())).append(',')
                    .append(csv(f.getPackageName())).append(',')
                    .append(csv(f.getPackageVersion())).append(',')
                    .append(f.getRiskScore()).append(',')
                    .append(csv(f.getStatus() == null ? "" : f.getStatus().name())).append(',')
                    .append(csv(f.getFingerprint())).append(',')
                    .append(csv(f.getAssignee())).append(',')
                    .append(csv(extractLicense(f))).append(',')
                    .append(f.getEpss() == null ? "" : f.getEpss()).append(',')
                    .append(f.isKev())
                    .append('\n');
            if (++n >= cap) break;
        }
        return sb.toString();
    }

    private static String extractLicense(FindingEntity f) {
        if (f.getCategory() != null && "LICENSE".equals(f.getCategory().name())) {
            String title = f.getTitle() == null ? "" : f.getTitle();
            int idx = title.toUpperCase(Locale.ROOT).indexOf("LICENSE");
            if (idx >= 0) return title.substring(Math.min(title.length(), idx)).replace(":", " ").trim();
            return title;
        }
        String tags = f.getComplianceTags();
        if (tags != null && tags.toUpperCase(Locale.ROOT).contains("LICENSE")) {
            return tags;
        }
        String sub = f.getSubCategory();
        if (sub != null && sub.toUpperCase(Locale.ROOT).contains("LICENSE")) return sub;
        return "";
    }

    private static String csv(String s) {
        if (s == null) return "";
        String v = s.replace("\"", "\"\"");
        if (v.contains(",") || v.contains("\"") || v.contains("\n") || v.contains("\r")) {
            return "\"" + v + "\"";
        }
        return v;
    }
}
