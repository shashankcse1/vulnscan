package com.vulnscan.engine.service;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 29 — DefectDojo-style reimport merge: fingerprint identity across scans,
 * preserve triage, auto-close absent OPEN findings on the prior scan.
 */
@Service
public class ReimportMergeService {

    private final FindingRepository findingRepository;
    private final ScanJobRepository scanJobRepository;
    private final AuditService auditService;

    public ReimportMergeService(FindingRepository findingRepository,
                                ScanJobRepository scanJobRepository,
                                AuditService auditService) {
        this.findingRepository = findingRepository;
        this.scanJobRepository = scanJobRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> merge(UUID currentScanId, UUID againstScanId, String actor) {
        if (currentScanId == null || againstScanId == null) {
            throw new IllegalArgumentException("current and against scan ids are required");
        }
        if (currentScanId.equals(againstScanId)) {
            throw new IllegalArgumentException("current and against must differ");
        }
        if (scanJobRepository.findById(currentScanId).isEmpty()) {
            throw new IllegalArgumentException("Current scan not found");
        }
        if (scanJobRepository.findById(againstScanId).isEmpty()) {
            throw new IllegalArgumentException("Against scan not found");
        }

        List<FindingEntity> current = findingRepository.findByScanJobId(currentScanId);
        List<FindingEntity> against = findingRepository.findByScanJobId(againstScanId);

        Map<String, FindingEntity> currByFp = index(current);
        Map<String, FindingEntity> prevByFp = index(against);

        Instant now = Instant.now();
        int neu = 0;
        int existing = 0;
        int preservedTriage = 0;
        int fixed = 0;

        for (Map.Entry<String, FindingEntity> e : currByFp.entrySet()) {
            FindingEntity cur = e.getValue();
            FindingEntity prev = prevByFp.get(e.getKey());
            if (prev == null) {
                neu++;
                cur.setLastSeen(now);
                if (cur.getFirstSeen() == null) cur.setFirstSeen(now);
                findingRepository.save(cur);
                continue;
            }
            existing++;
            if (prev.getFirstSeen() != null) {
                cur.setFirstSeen(prev.getFirstSeen());
            }
            cur.setLastSeen(now);
            boolean triage = false;
            if (prev.getStatus() == FindingStatus.ACCEPTED
                    || prev.getStatus() == FindingStatus.FALSE_POSITIVE) {
                cur.setStatus(prev.getStatus());
                triage = true;
            }
            if (prev.getAssignee() != null && !prev.getAssignee().isBlank()) {
                cur.setAssignee(prev.getAssignee());
                triage = true;
            }
            if (triage) preservedTriage++;
            findingRepository.save(cur);
        }

        for (Map.Entry<String, FindingEntity> e : prevByFp.entrySet()) {
            if (currByFp.containsKey(e.getKey())) continue;
            FindingEntity prev = e.getValue();
            if (prev.getStatus() != FindingStatus.OPEN) continue;
            prev.setStatus(FindingStatus.FIXED);
            prev.setLastSeen(now);
            findingRepository.save(prev);
            fixed++;
        }

        String who = actor == null || actor.isBlank() ? "system" : actor;
        auditService.record("REIMPORT_MERGE", who, "Scan", currentScanId.toString(),
                "against=" + againstScanId + " new=" + neu + " existing=" + existing
                        + " fixed=" + fixed + " preservedTriage=" + preservedTriage);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("currentScanId", currentScanId.toString());
        out.put("againstScanId", againstScanId.toString());
        out.put("new", neu);
        out.put("existing", existing);
        out.put("fixed", fixed);
        out.put("preservedTriage", preservedTriage);
        out.put("currentFindings", current.size());
        out.put("againstFindings", against.size());
        out.put("cue", "DefectDojo-style reimport merge by fingerprint — OSS VM parity lite");
        return out;
    }

    private static Map<String, FindingEntity> index(List<FindingEntity> findings) {
        Map<String, FindingEntity> map = new HashMap<>();
        for (FindingEntity f : findings) {
            String fp = f.getFingerprint();
            if (fp == null || fp.isBlank()) continue;
            // Skip import banner / info rollup rows
            String title = f.getTitle() == null ? "" : f.getTitle().toLowerCase(Locale.ROOT);
            if (title.startsWith("imported ") && title.contains(" findings from ")) continue;
            map.putIfAbsent(fp, f);
        }
        return map;
    }
}
