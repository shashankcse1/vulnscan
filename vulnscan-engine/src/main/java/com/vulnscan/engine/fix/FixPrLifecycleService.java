package com.vulnscan.engine.fix;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.AutoPrPrEntity;
import com.vulnscan.core.entity.AutoPrRunEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.AutoPrPrRepository;
import com.vulnscan.core.repository.AutoPrRunRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.program.FindingProgramService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Wave 60 — Dependabot-style Fix-PR lifecycle: persist runs/PRs, sync state, close findings on merge.
 */
@Service
public class FixPrLifecycleService {

    private static final Set<String> STATES = Set.of(
            "PLANNED", "DRY_RUN", "OPEN", "MERGED", "CLOSED", "FAILED");
    private static final Pattern PR_NUM = Pattern.compile("/pull/(\\d+)");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final AutoPrRunRepository runRepository;
    private final AutoPrPrRepository prRepository;
    private final FindingRepository findingRepository;
    private final FindingProgramService findingProgramService;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public FixPrLifecycleService(AutoPrRunRepository runRepository,
                                 AutoPrPrRepository prRepository,
                                 FindingRepository findingRepository,
                                 FindingProgramService findingProgramService,
                                 AuditService auditService) {
        this.runRepository = runRepository;
        this.prRepository = prRepository;
        this.findingRepository = findingRepository;
        this.findingProgramService = findingProgramService;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> recordTick(Map<String, Object> tick, UUID tenantId, String actor) {
        AutoPrRunEntity run = new AutoPrRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setStatus(String.valueOf(tick.getOrDefault("status", "OK")));
        run.setPlanned(intVal(tick.get("planned")));
        run.setRepoCount(intVal(tick.get("repoCount")));
        run.setGroupCount(intVal(tick.get("groupCount")));
        run.setActor(actor == null ? "system-auto-prs" : actor);
        run.setCreatedAt(Instant.now());
        if (tick.get("error") != null) {
            String err = String.valueOf(tick.get("error"));
            run.setError(err.length() > 2048 ? err.substring(0, 2048) : err);
        }
        try {
            if (tick.get("plannedByRepo") != null) {
                run.setPlannedByRepoJson(MAPPER.writeValueAsString(tick.get("plannedByRepo")));
            }
        } catch (Exception ignored) {
        }
        runRepository.save(run);

        // Link recently registered PRs (from FixPrService) that have no runId yet
        int linked = 0;
        Instant since = Instant.now().minusSeconds(120);
        for (AutoPrPrEntity pr : prRepository.findAllByOrderByCreatedAtDesc()) {
            if (linked >= Math.max(1, run.getPlanned())) break;
            if (pr.getRunId() != null) continue;
            if (pr.getCreatedAt() != null && pr.getCreatedAt().isBefore(since)) continue;
            pr.setRunId(run.getId());
            pr.setUpdatedAt(Instant.now());
            prRepository.save(pr);
            linked++;
        }

        Map<String, Object> out = toRunView(run);
        out.put("prsRecorded", linked);
        out.put("prs", prRepository.findByRunIdOrderByCreatedAtDesc(run.getId()).stream()
                .map(this::toPrView).toList());
        out.put("cue", "Auto-PR tick persisted — history survives restart");
        return out;
    }

    @Transactional
    public Map<String, Object> register(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String ownerRepo = str(body, "ownerRepo");
        if (ownerRepo == null || !ownerRepo.contains("/")) {
            throw new IllegalArgumentException("ownerRepo required (org/repo)");
        }
        AutoPrPrEntity e = new AutoPrPrEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setOwnerRepo(ownerRepo.trim());
        e.setBranch(str(body, "branch"));
        e.setBaseBranch(str(body, "baseBranch"));
        e.setPrUrl(str(body, "pullRequestUrl") != null ? str(body, "pullRequestUrl") : str(body, "prUrl"));
        e.setPrNumber(parsePrNumber(body.get("prNumber"), e.getPrUrl()));
        e.setDryRun(body.get("dryRun") == null || Boolean.parseBoolean(String.valueOf(body.get("dryRun"))));
        e.setFindingIdsJson(serializeFindingIds(body.get("findingIds"), body.get("scanId")));
        if (body.get("runId") != null && !String.valueOf(body.get("runId")).isBlank()) {
            e.setRunId(UUID.fromString(String.valueOf(body.get("runId"))));
        }
        if (body.get("scanId") != null && !String.valueOf(body.get("scanId")).isBlank()) {
            e.setScanJobId(UUID.fromString(String.valueOf(body.get("scanId"))));
        }
        String state = str(body, "state");
        if (state == null || state.isBlank()) {
            if (body.get("error") != null || "FAILED".equalsIgnoreCase(String.valueOf(body.get("detail")))) {
                state = "FAILED";
            } else if (e.getPrUrl() != null && !e.getPrUrl().isBlank()) {
                state = "OPEN";
            } else if (e.isDryRun()) {
                state = "DRY_RUN";
            } else {
                state = "PLANNED";
            }
        } else {
            state = normalizeState(state);
        }
        e.setState(state);
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        if (body.get("detail") != null) {
            String d = String.valueOf(body.get("detail"));
            e.setLastSyncDetail(d.length() > 1024 ? d.substring(0, 1024) : d);
        }
        prRepository.save(e);
        auditService.record("FIX_PR_REGISTERED", actor, "AutoPrPr", e.getId().toString(),
                e.getOwnerRepo() + " " + e.getState(), tenantId);
        Map<String, Object> out = toPrView(e);
        out.put("cue", "Fix-PR lifecycle row registered");
        return out;
    }

    /** Called from FixPrService after create (dry-run or live). */
    @Transactional
    public void registerFromFixPr(Map<String, Object> result, UUID tenantId, String actor) {
        if (result == null) return;
        try {
            Map<String, Object> body = new LinkedHashMap<>(result);
            body.putIfAbsent("pullRequestUrl", result.get("pullRequestUrl"));
            register(body, tenantId, actor == null ? "api" : actor);
        } catch (Exception ignored) {
            // never fail the Fix-PR path on lifecycle persistence
        }
    }

    public Map<String, Object> listRuns(int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 20 : limit, 100));
        List<Map<String, Object>> items = runRepository.findAllByOrderByCreatedAtDesc().stream()
                .limit(lim)
                .map(this::toRunView)
                .toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Persisted auto-PR runs (Wave 60)");
        return out;
    }

    public Map<String, Object> getRun(UUID id) {
        AutoPrRunEntity run = runRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Run not found"));
        Map<String, Object> out = toRunView(run);
        out.put("prs", prRepository.findByRunIdOrderByCreatedAtDesc(id).stream().map(this::toPrView).toList());
        out.put("cue", "Auto-PR run detail with tracked PRs");
        return out;
    }

    public Map<String, Object> listPrs(String state, String ownerRepo, int limit) {
        int lim = Math.max(1, Math.min(limit <= 0 ? 50 : limit, 200));
        List<AutoPrPrEntity> rows;
        if (ownerRepo != null && !ownerRepo.isBlank()) {
            rows = prRepository.findByOwnerRepoIgnoreCaseOrderByCreatedAtDesc(ownerRepo.trim());
        } else if (state != null && !state.isBlank()) {
            rows = prRepository.findByStateOrderByCreatedAtDesc(normalizeState(state));
        } else {
            rows = prRepository.findAllByOrderByCreatedAtDesc();
        }
        String stateNeedle = state == null || state.isBlank() ? null : normalizeState(state);
        List<Map<String, Object>> items = rows.stream()
                .filter(e -> stateNeedle == null || stateNeedle.equals(e.getState()))
                .limit(lim)
                .map(this::toPrView)
                .toList();
        Map<String, Long> byState = new LinkedHashMap<>();
        for (String s : STATES) byState.put(s, 0L);
        for (AutoPrPrEntity e : prRepository.findAll()) {
            byState.merge(e.getState() == null ? "PLANNED" : e.getState(), 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("byState", byState);
        out.put("cue", "Tracked Fix-PRs — sync to refresh OPEN/MERGED/CLOSED");
        return out;
    }

    public Map<String, Object> getPr(UUID id) {
        AutoPrPrEntity e = prRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Fix-PR not found"));
        Map<String, Object> out = toPrView(e);
        out.put("cue", "Fix-PR lifecycle detail");
        return out;
    }

    public Map<String, Object> history(int limit) {
        Map<String, Object> runs = listRuns(limit);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", runs.get("count"));
        out.put("items", runs.get("items"));
        out.put("source", "db");
        out.put("cue", "Persisted auto-PR history (replaces in-memory ring)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }
        String forceState = body == null ? null : str(body, "forceState");
        if (forceState == null && body != null) forceState = str(body, "simulateState");
        String token = System.getenv().getOrDefault("GITHUB_TOKEN", "");

        List<AutoPrPrEntity> candidates = prRepository.findAllByOrderByCreatedAtDesc().stream()
                .filter(e -> "OPEN".equals(e.getState()) || "DRY_RUN".equals(e.getState())
                        || "PLANNED".equals(e.getState()))
                .limit(limit)
                .toList();

        List<Map<String, Object>> transitions = new ArrayList<>();
        int updated = 0;
        for (AutoPrPrEntity e : candidates) {
            String previous = e.getState();
            String next = previous;
            String detail;
            if (forceState != null && !forceState.isBlank()) {
                next = normalizeState(forceState);
                detail = "forced/simulated state";
            } else if (e.getPrNumber() == null || e.getPrUrl() == null || e.getPrUrl().isBlank()) {
                detail = "no prNumber/url — skip GitHub sync";
            } else if (token.isBlank()) {
                detail = "GITHUB_TOKEN missing — dry preview only";
            } else {
                try {
                    Map<String, Object> gh = fetchGithubPr(e.getOwnerRepo(), e.getPrNumber(), token);
                    next = mapGithubState(gh);
                    detail = "github state=" + gh.getOrDefault("state", "?")
                            + " merged=" + gh.getOrDefault("merged", false);
                } catch (Exception ex) {
                    detail = "github error: " + ex.getMessage();
                }
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", e.getId().toString());
            row.put("ownerRepo", e.getOwnerRepo());
            row.put("prNumber", e.getPrNumber());
            row.put("from", previous);
            row.put("to", next);
            row.put("changed", !previous.equals(next));
            row.put("detail", detail);
            transitions.add(row);
            if (!dryRun && !previous.equals(next)) {
                e.setState(next);
                e.setLastSyncedAt(Instant.now());
                e.setLastSyncDetail(detail.length() > 1024 ? detail.substring(0, 1024) : detail);
                e.setUpdatedAt(Instant.now());
                if ("MERGED".equals(next)) e.setMergedAt(Instant.now());
                prRepository.save(e);
                updated++;
            } else if (!dryRun) {
                e.setLastSyncedAt(Instant.now());
                e.setLastSyncDetail(detail.length() > 1024 ? detail.substring(0, 1024) : detail);
                e.setUpdatedAt(Instant.now());
                prRepository.save(e);
            }
        }
        auditService.record("FIX_PR_SYNC", actor, "AutoPrPr", "sync",
                "dryRun=" + dryRun + " updated=" + updated, tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("checked", transitions.size());
        out.put("updated", updated);
        out.put("transitions", transitions);
        out.put("githubTokenPresent", !token.isBlank());
        out.put("cue", dryRun
                ? "Sync dry-run — set dryRun:false to persist; forceState=MERGED for lab without GitHub"
                : "Fix-PR lifecycle sync completed");
        return out;
    }

    @Transactional
    public Map<String, Object> closeFindings(UUID prId, Map<String, Object> body, String actor, UUID tenantId) {
        AutoPrPrEntity e = prRepository.findById(prId)
                .orElseThrow(() -> new IllegalArgumentException("Fix-PR not found"));
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean allowNonMerged = body != null && Boolean.parseBoolean(String.valueOf(body.get("force")));
        if (!"MERGED".equals(e.getState()) && !allowNonMerged) {
            throw new IllegalArgumentException("close-findings requires MERGED state (or force=true)");
        }
        List<UUID> ids = parseFindingIds(e.getFindingIdsJson());
        if (ids.isEmpty() && e.getScanJobId() != null) {
            ids = findingRepository.findByScanJobId(e.getScanJobId()).stream()
                    .map(FindingEntity::getId)
                    .limit(50)
                    .toList();
        }
        List<String> closed = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        for (UUID id : ids) {
            FindingEntity f = findingRepository.findById(id).orElse(null);
            if (f == null) {
                skipped.add(id + ":missing");
                continue;
            }
            if (f.getStatus() == FindingStatus.FIXED) {
                skipped.add(id + ":already-fixed");
                continue;
            }
            if (dryRun) {
                closed.add(id.toString());
            } else {
                findingProgramService.setStatus(id, FindingStatus.FIXED, actor);
                closed.add(id.toString());
            }
        }
        if (!dryRun) {
            e.setFindingsClosed(closed.size());
            e.setUpdatedAt(Instant.now());
            e.setLastSyncDetail("closed " + closed.size() + " findings");
            prRepository.save(e);
            auditService.record("FIX_PR_CLOSE_FINDINGS", actor, "AutoPrPr", e.getId().toString(),
                    "closed=" + closed.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", e.getId().toString());
        out.put("state", e.getState());
        out.put("dryRun", dryRun);
        out.put("wouldClose", closed.size());
        out.put("closed", dryRun ? List.of() : closed);
        out.put("candidates", closed);
        out.put("skipped", skipped);
        out.put("cue", dryRun
                ? "Close-findings dry-run — set dryRun:false to mark FIXED"
                : "Findings marked FIXED from merged Fix-PR");
        return out;
    }

    public Map<String, Object> summary() {
        Map<String, Object> listed = listPrs(null, null, 5);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("runCount", runRepository.count());
        out.put("prCount", prRepository.count());
        out.put("byState", listed.get("byState"));
        out.put("recent", listed.get("items"));
        out.put("cue", "Fix-PR lifecycle summary — Dependabot status lite");
        return out;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> fetchGithubPr(String ownerRepo, int number, String token) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create("https://api.github.com/repos/" + ownerRepo + "/pulls/" + number))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", "Bearer " + token)
                .header("User-Agent", "vulnscan")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("GitHub " + resp.statusCode());
        }
        return MAPPER.readValue(resp.body(), Map.class);
    }

    private static String mapGithubState(Map<String, Object> gh) {
        boolean merged = Boolean.TRUE.equals(gh.get("merged"))
                || "true".equalsIgnoreCase(String.valueOf(gh.get("merged")));
        if (merged) return "MERGED";
        String state = String.valueOf(gh.getOrDefault("state", "open")).toLowerCase(Locale.ROOT);
        if ("closed".equals(state)) return "CLOSED";
        return "OPEN";
    }

    private String serializeFindingIds(Object raw, Object scanId) {
        List<String> ids = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                if (o != null) ids.add(String.valueOf(o));
            }
        }
        if (ids.isEmpty() && scanId != null && !String.valueOf(scanId).isBlank()) {
            try {
                UUID sid = UUID.fromString(String.valueOf(scanId));
                findingRepository.findByScanJobId(sid).stream()
                        .limit(40)
                        .forEach(f -> ids.add(f.getId().toString()));
            } catch (Exception ignored) {
            }
        }
        try {
            return MAPPER.writeValueAsString(ids);
        } catch (Exception e) {
            return "[]";
        }
    }

    private List<UUID> parseFindingIds(String json) {
        List<UUID> out = new ArrayList<>();
        if (json == null || json.isBlank()) return out;
        try {
            List<String> raw = MAPPER.readValue(json, new TypeReference<>() {});
            for (String s : raw) {
                try {
                    out.add(UUID.fromString(s));
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static Integer parsePrNumber(Object raw, String url) {
        if (raw instanceof Number n) return n.intValue();
        if (raw != null && !String.valueOf(raw).isBlank()) {
            try {
                return Integer.parseInt(String.valueOf(raw).trim());
            } catch (Exception ignored) {
            }
        }
        if (url != null) {
            Matcher m = PR_NUM.matcher(url);
            if (m.find()) return Integer.parseInt(m.group(1));
        }
        return null;
    }

    private static String normalizeState(String raw) {
        String s = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        if ("DRYRUN".equals(s)) s = "DRY_RUN";
        if (!STATES.contains(s)) {
            throw new IllegalArgumentException("state must be one of " + STATES);
        }
        return s;
    }

    private Map<String, Object> toRunView(AutoPrRunEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("status", e.getStatus());
        m.put("planned", e.getPlanned());
        m.put("repoCount", e.getRepoCount());
        m.put("groupCount", e.getGroupCount());
        m.put("error", e.getError());
        m.put("actor", e.getActor());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("at", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("ok", "OK".equalsIgnoreCase(e.getStatus()));
        return m;
    }

    private Map<String, Object> toPrView(AutoPrPrEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("runId", e.getRunId() == null ? null : e.getRunId().toString());
        m.put("scanId", e.getScanJobId() == null ? null : e.getScanJobId().toString());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("branch", e.getBranch());
        m.put("baseBranch", e.getBaseBranch());
        m.put("prUrl", e.getPrUrl());
        m.put("prNumber", e.getPrNumber());
        m.put("state", e.getState());
        m.put("dryRun", e.isDryRun());
        m.put("findingIds", parseFindingIds(e.getFindingIdsJson()).stream().map(UUID::toString).toList());
        m.put("findingsClosed", e.getFindingsClosed());
        m.put("mergedAt", e.getMergedAt() == null ? null : e.getMergedAt().toString());
        m.put("lastSyncedAt", e.getLastSyncedAt() == null ? null : e.getLastSyncedAt().toString());
        m.put("lastSyncDetail", e.getLastSyncDetail());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private static int intVal(Object o) {
        if (o instanceof Number n) return n.intValue();
        if (o == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(o));
        } catch (Exception e) {
            return 0;
        }
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String v = String.valueOf(body.get(key));
        return "null".equals(v) ? null : v;
    }
}
