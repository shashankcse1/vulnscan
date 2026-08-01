package com.vulnscan.engine.sla;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Wave 13 — SLA burn-down chart series (open vs overdue by day bucket).
 * Inspired by DefectDojo SLA aging / dashboard burn-down style charts.
 */
@Service
public class SlaBurndownService {

    private final FindingRepository findingRepository;
    private final FindingSlaService findingSlaService;

    public SlaBurndownService(FindingRepository findingRepository, FindingSlaService findingSlaService) {
        this.findingRepository = findingRepository;
        this.findingSlaService = findingSlaService;
    }

    public Map<String, Object> burndown(int days) {
        int window = Math.max(7, Math.min(days, 90));
        LocalDate today = LocalDate.now(ZoneOffset.UTC);
        List<FindingEntity> top = findingRepository.findTop200ByOrderByRiskScoreDesc();

        List<Map<String, Object>> series = new ArrayList<>();
        for (int i = window - 1; i >= 0; i--) {
            LocalDate day = today.minusDays(i);
            Instant endOfDay = day.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC);
            int open = 0;
            int overdue = 0;
            int dueSoon = 0;
            Instant soon = endOfDay.plus(7, ChronoUnit.DAYS);
            for (FindingEntity f : top) {
                if (f.getStatus() != null && f.getStatus() != FindingStatus.OPEN) continue;
                Instant first = f.getFirstSeen() == null ? Instant.EPOCH : f.getFirstSeen();
                if (first.isAfter(endOfDay)) continue;
                if (f.getSlaDueAt() == null) {
                    findingSlaService.apply(f, null);
                }
                Instant due = f.getSlaDueAt();
                open++;
                if (due != null && due.isBefore(endOfDay)) overdue++;
                else if (due != null && due.isBefore(soon)) dueSoon++;
            }
            Map<String, Object> point = new LinkedHashMap<>();
            point.put("date", day.toString());
            point.put("open", open);
            point.put("overdue", overdue);
            point.put("dueSoon", dueSoon);
            point.put("remaining", Math.max(0, open - overdue));
            series.add(point);
        }

        Map<String, Object> snap = findingSlaService.dashboard();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("windowDays", window);
        out.put("series", series);
        out.put("latest", series.isEmpty() ? Map.of() : series.get(series.size() - 1));
        out.put("dashboard", Map.of(
                "overdue", snap.get("overdue"),
                "dueSoon7d", snap.get("dueSoon7d"),
                "openSampled", snap.get("openSampled")));
        out.put("cue", "SLA burn-down chart series from open findings × due dates — not historical warehouse");
        return out;
    }
}
