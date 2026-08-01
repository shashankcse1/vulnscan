package com.vulnscan.engine.schedule;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.core.repository.ScheduleRepository;
import com.vulnscan.engine.service.ScanService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class ScheduleService {
    private static final Logger log = LoggerFactory.getLogger(ScheduleService.class);

    private final ScheduleRepository scheduleRepository;
    private final ScanService scanService;
    private final ObjectMapper mapper = new ObjectMapper();

    public ScheduleService(ScheduleRepository scheduleRepository, ScanService scanService) {
        this.scheduleRepository = scheduleRepository;
        this.scanService = scanService;
    }

    @Transactional
    public ScheduleEntity create(String cron, ScanTargetType type, String target, Map<String, String> options) {
        CronExpression.parse(cron); // validate
        ScheduleEntity e = new ScheduleEntity();
        e.setId(UUID.randomUUID());
        e.setCron(cron);
        e.setTargetType(type);
        e.setTarget(target);
        e.setEnabled(true);
        e.setCreatedAt(Instant.now());
        try {
            e.setOptionsJson(mapper.writeValueAsString(options == null ? Map.of() : options));
        } catch (Exception ex) {
            e.setOptionsJson("{}");
        }
        return scheduleRepository.save(e);
    }

    public List<ScheduleEntity> list() {
        return scheduleRepository.findAll();
    }

    /** @return true if a schedule with this id existed and was deleted. */
    @Transactional
    public boolean delete(UUID id) {
        if (id == null || !scheduleRepository.existsById(id)) {
            return false;
        }
        scheduleRepository.deleteById(id);
        return true;
    }

    /** Wave 41 — update cron/enabled/target/options. */
    @Transactional
    public ScheduleEntity update(UUID id, Map<String, Object> body) {
        ScheduleEntity e = scheduleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Schedule not found"));
        if (body == null) return e;
        if (body.get("cron") != null && !String.valueOf(body.get("cron")).isBlank()) {
            String cron = String.valueOf(body.get("cron")).trim();
            CronExpression.parse(cron);
            e.setCron(cron);
        }
        if (body.get("enabled") != null) {
            e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        }
        if (body.get("target") != null && !String.valueOf(body.get("target")).isBlank()) {
            e.setTarget(String.valueOf(body.get("target")).trim());
        }
        if (body.get("targetType") != null) {
            e.setTargetType(ScanTargetType.valueOf(String.valueOf(body.get("targetType")).trim()));
        }
        if (body.get("options") instanceof Map<?, ?> m) {
            Map<String, String> opts = new HashMap<>();
            m.forEach((k, v) -> opts.put(String.valueOf(k), String.valueOf(v)));
            try {
                e.setOptionsJson(mapper.writeValueAsString(opts));
            } catch (Exception ex) {
                e.setOptionsJson("{}");
            }
        }
        return scheduleRepository.save(e);
    }

    /**
     * Wave 41 — run schedule immediately (enqueue scan; does not block on completion).
     */
    @Transactional
    public Map<String, Object> runNow(UUID id) {
        ScheduleEntity s = scheduleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Schedule not found"));
        Map<String, String> opts = readOptions(s.getOptionsJson());
        var job = scanService.createScan(s.getTargetType(), s.getTarget(), opts);
        s.setLastRunAt(Instant.now());
        scheduleRepository.save(s);
        scanService.executeAsync(job.getId());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scheduleId", s.getId().toString());
        out.put("scanId", job.getId().toString());
        out.put("lastRunAt", s.getLastRunAt().toString());
        out.put("enabled", s.isEnabled());
        out.put("cue", "Schedule run-now — scan enqueued");
        return out;
    }

    @Scheduled(fixedDelayString = "${vulnscan.schedule.poll-ms:60000}")
    public void tick() {
        ZonedDateTime now = ZonedDateTime.now(ZoneId.systemDefault());
        for (ScheduleEntity s : scheduleRepository.findByEnabledTrue()) {
            try {
                CronExpression expr = CronExpression.parse(s.getCron());
                ZonedDateTime last = s.getLastRunAt() == null
                        ? now.minusMinutes(2)
                        : s.getLastRunAt().atZone(ZoneId.systemDefault());
                ZonedDateTime next = expr.next(last);
                if (next != null && !next.isAfter(now)) {
                    Map<String, String> opts = readOptions(s.getOptionsJson());
                    scanService.createAndRun(s.getTargetType(), s.getTarget(), opts);
                    s.setLastRunAt(Instant.now());
                    scheduleRepository.save(s);
                    log.info("Scheduled scan executed for {}", s.getId());
                }
            } catch (Exception e) {
                log.warn("Schedule {} failed: {}", s.getId(), e.getMessage());
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> readOptions(String json) {
        try {
            Map<String, Object> raw = mapper.readValue(json, Map.class);
            Map<String, String> out = new HashMap<>();
            raw.forEach((k, v) -> out.put(k, String.valueOf(v)));
            return out;
        } catch (Exception e) {
            return Map.of();
        }
    }
}
