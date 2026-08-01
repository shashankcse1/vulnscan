package com.vulnscan.server.api;

import com.vulnscan.core.domain.Role;
import com.vulnscan.core.entity.ScheduleEntity;
import com.vulnscan.engine.schedule.ScheduleService;
import com.vulnscan.engine.watch.WatchlistService;
import com.vulnscan.server.security.AuthContext;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

/**
 * Wave 41 — watchlists + schedule ops (PUT / run-now).
 */
@RestController
@RequestMapping("/api/v1")
public class WatchScheduleOpsController {

    private final WatchlistService watchlistService;
    private final ScheduleService scheduleService;

    public WatchScheduleOpsController(WatchlistService watchlistService, ScheduleService scheduleService) {
        this.watchlistService = watchlistService;
        this.scheduleService = scheduleService;
    }

    @GetMapping("/watchlists")
    public Map<String, Object> watchlists() {
        AuthContext.requireAtLeast(Role.VIEWER);
        return watchlistService.list(AuthContext.tenantId());
    }

    @PostMapping("/watchlists")
    public Map<String, Object> createWatchlist(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return watchlistService.create(body, AuthContext.tenantId(), AuthContext.subject());
    }

    @DeleteMapping("/watchlists/{id}")
    public Map<String, Object> deleteWatchlist(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return watchlistService.delete(id, AuthContext.subject());
    }

    @GetMapping("/watchlists/matches")
    public Map<String, Object> watchlistMatches(@RequestParam(defaultValue = "50") int limit) {
        AuthContext.requireAtLeast(Role.VIEWER);
        return watchlistService.matches(AuthContext.tenantId(), limit);
    }

    @PutMapping("/schedules/{id}")
    public ScheduleEntity updateSchedule(@PathVariable UUID id, @RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return scheduleService.update(id, body);
    }

    @PostMapping("/schedules/{id}/run-now")
    public Map<String, Object> runScheduleNow(@PathVariable UUID id) {
        AuthContext.requireAtLeast(Role.ANALYST);
        return scheduleService.runNow(id);
    }
}
