package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.DtNotificationRuleEntity;
import com.vulnscan.core.entity.DtProjectAclEntity;
import com.vulnscan.core.entity.DtProjectCatalogEntity;
import com.vulnscan.core.entity.DtSyncRunEntity;
import com.vulnscan.core.entity.DtTeamCatalogEntity;
import com.vulnscan.core.entity.DtTeamMemberEntity;
import com.vulnscan.core.entity.NotificationChannelEntity;
import com.vulnscan.core.repository.DtNotificationRuleRepository;
import com.vulnscan.core.repository.DtProjectAclRepository;
import com.vulnscan.core.repository.DtProjectCatalogRepository;
import com.vulnscan.core.repository.DtSyncRunRepository;
import com.vulnscan.core.repository.DtTeamCatalogRepository;
import com.vulnscan.core.repository.DtTeamMemberRepository;
import com.vulnscan.core.repository.NotificationChannelRepository;
import com.vulnscan.engine.audit.AuditService;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 81 — Dependency-Track teams / project ACL / notification rules lite.
 * Not finding bidirectional sync; not full DT SaaS ACL product.
 */
@Service
public class DtTeamAclService {

    private static final Set<String> ROLES = Set.of(
            "VIEW", "ANALYZE", "PORTFOLIO_MANAGEMENT", "POLICY_MANAGEMENT", "ACCESS_MANAGEMENT");

    private final DtTeamCatalogRepository teamRepository;
    private final DtTeamMemberRepository memberRepository;
    private final DtProjectAclRepository aclRepository;
    private final DtNotificationRuleRepository notificationRepository;
    private final DtProjectCatalogRepository projectCatalogRepository;
    private final DtSyncRunRepository syncRunRepository;
    private final NotificationChannelRepository channelRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public DtTeamAclService(DtTeamCatalogRepository teamRepository,
                            DtTeamMemberRepository memberRepository,
                            DtProjectAclRepository aclRepository,
                            DtNotificationRuleRepository notificationRepository,
                            DtProjectCatalogRepository projectCatalogRepository,
                            DtSyncRunRepository syncRunRepository,
                            NotificationChannelRepository channelRepository,
                            AuditService auditService) {
        this.teamRepository = teamRepository;
        this.memberRepository = memberRepository;
        this.aclRepository = aclRepository;
        this.notificationRepository = notificationRepository;
        this.projectCatalogRepository = projectCatalogRepository;
        this.syncRunRepository = syncRunRepository;
        this.channelRepository = channelRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listTeams(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (DtTeamCatalogEntity e : teamsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getLocalGroup() != null && !e.getLocalGroup().isBlank();
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + e.getDtTeamUuid() + " "
                        + nullToEmpty(e.getLocalGroup())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(teamView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "DT teams catalog — sync/bind/ACL (Wave 81)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> teamsSummary(UUID tenantId) {
        List<DtTeamCatalogEntity> teams = teamsFor(tenantId);
        int bound = 0;
        int members = 0;
        for (DtTeamCatalogEntity t : teams) {
            if (t.getLocalGroup() != null && !t.getLocalGroup().isBlank()) bound++;
            members += (int) memberRepository.countByTeamId(t.getId());
        }
        Set<UUID> projectsWithAcl = new LinkedHashSet<>();
        for (DtProjectAclEntity a : aclRepository.findAllByOrderByCreatedAtAsc()) {
            if (tenantId == null || tenantId.equals(a.getTenantId()) || a.getTenantId() == null) {
                projectsWithAcl.add(a.getProjectCatalogId());
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("teams", teams.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, teams.size() - bound));
        out.put("members", members);
        out.put("projectsWithAcl", projectsWithAcl.size());
        out.put("aclRows", aclRepository.count());
        out.put("notificationRules", notificationRepository.count());
        out.put("notificationsBound", notificationRepository.countByLocalChannelIdIsNotNull());
        out.put("seedSource", teamRepository.countBySource("SEED"));
        out.put("liveSource", teamRepository.countBySource("LIVE"));
        out.put("cue", "DT teams/ACL/notifications summary (Wave 81)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncTeams(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("VULNSCAN_DT_URL");
        String key = env("VULNSCAN_DT_API_KEY");
        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && key != null) {
            mode = "teams-live";
            try {
                candidates.addAll(fetchDtTeams(base, key, limit));
            } catch (Exception ex) {
                mode = "teams-seed(live-failed)";
                candidates.addAll(seedTeams(limit));
            }
        } else {
            mode = forceSeed ? "teams-forceSeed" : "teams-seed(no-dt)";
            candidates.addAll(seedTeams(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(teamView(upsertTeam(tenantId, c, mode.contains("live") && !mode.contains("failed")
                        ? "LIVE" : "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("DT_TEAMS_SYNC", actor, "DtTeamCatalog", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "DT teams sync dry-run — set dryRun:false; forceSeed for lab"
                : "DT teams catalog synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bindTeam(UUID teamId, Map<String, Object> body, UUID tenantId, String actor) {
        DtTeamCatalogEntity e = teamRepository.findById(teamId)
                .orElseThrow(() -> new IllegalArgumentException("DT team not found"));
        String localGroup = body != null && body.get("localGroup") != null
                ? String.valueOf(body.get("localGroup")).trim() : null;
        if (localGroup == null || localGroup.isBlank()) {
            localGroup = "dt-team-" + slug(e.getName());
        }
        e.setLocalGroup(localGroup);
        e.setUpdatedAt(Instant.now());
        teamRepository.save(e);
        recordRun(tenantId, "bind-team", false, 0, 0, 1, null, actor);
        auditService.record("DT_TEAM_BOUND", actor, "DtTeamCatalog", e.getId().toString(),
                localGroup, tenantId);
        Map<String, Object> out = teamView(e);
        out.put("cue", "DT team bound to local group cue");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listNotifications(UUID tenantId, String q, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (DtNotificationRuleEntity e : notificationsFor(tenantId)) {
            if (needle != null) {
                String hay = (e.getName() + " " + e.getTriggerType() + " "
                        + nullToEmpty(e.getPublisher())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(notificationView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "DT notification rules catalog (Wave 81)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncNotifications(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String base = env("VULNSCAN_DT_URL");
        String key = env("VULNSCAN_DT_API_KEY");
        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && base != null && key != null) {
            mode = "notifications-live";
            try {
                candidates.addAll(fetchDtNotifications(base, key, limit));
            } catch (Exception ex) {
                mode = "notifications-seed(live-failed)";
                candidates.addAll(seedNotifications(limit));
            }
        } else {
            mode = forceSeed ? "notifications-forceSeed" : "notifications-seed(no-dt)";
            candidates.addAll(seedNotifications(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            for (Map<String, Object> c : candidates) {
                upserted.add(notificationView(upsertNotification(tenantId, c,
                        mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED")));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("DT_NOTIFICATIONS_SYNC", actor, "DtNotificationRule", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "DT notifications sync dry-run — set dryRun:false; forceSeed for lab"
                : "DT notification rules synced");
        return out;
    }

    @Transactional
    public Map<String, Object> previewNotifications(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }
        UUID preferChannel = null;
        if (body != null && body.get("localChannelId") != null
                && !String.valueOf(body.get("localChannelId")).isBlank()) {
            preferChannel = UUID.fromString(String.valueOf(body.get("localChannelId")));
            if (channelRepository.findById(preferChannel).isEmpty()) {
                throw new IllegalArgumentException("localChannelId not found");
            }
        }

        List<Map<String, Object>> items = new ArrayList<>();
        int bound = 0;
        for (DtNotificationRuleEntity e : notificationsFor(tenantId)) {
            if (!e.isEnabled()) continue;
            if (items.size() >= limit) break;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", e.getId().toString());
            row.put("name", e.getName());
            row.put("triggerType", e.getTriggerType());
            row.put("publisher", e.getPublisher());
            row.put("localEvent", mapTriggerToLocalEvent(e.getTriggerType()));
            UUID channelId = preferChannel != null ? preferChannel : e.getLocalChannelId();
            if (channelId == null) {
                channelId = firstEnabledChannelId();
            }
            row.put("localChannelId", channelId == null ? null : channelId.toString());
            row.put("wouldBind", channelId != null);
            if (!dryRun && channelId != null) {
                e.setLocalChannelId(channelId);
                e.setUpdatedAt(Instant.now());
                notificationRepository.save(e);
                bound++;
                row.put("bound", true);
            }
            items.add(row);
        }

        recordRun(tenantId, "notifications-preview", dryRun, 0, 0, dryRun ? 0 : bound, null, actor);
        auditService.record("DT_NOTIFICATIONS_PREVIEW", actor, "DtNotificationRule", null,
                "bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("previewed", items.size());
        out.put("bound", dryRun ? 0 : bound);
        out.put("items", items);
        out.put("cue", dryRun
                ? "Preview maps DT triggers → local notification-channel events; dryRun:false binds"
                : "DT notification rules bound to local channels");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getProjectAcl(UUID projectCatalogId, UUID tenantId) {
        DtProjectCatalogEntity project = projectCatalogRepository.findById(projectCatalogId)
                .orElseThrow(() -> new IllegalArgumentException("DT catalog project not found"));
        List<Map<String, Object>> items = new ArrayList<>();
        for (DtProjectAclEntity a : aclRepository.findByProjectCatalogIdOrderByCreatedAtAsc(projectCatalogId)) {
            items.add(aclView(a));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("projectCatalogId", project.getId().toString());
        out.put("projectName", project.getName());
        out.put("count", items.size());
        out.put("items", items);
        out.put("roles", ROLES);
        out.put("cue", "DT project ACL (Wave 81)");
        return out;
    }

    @Transactional
    public Map<String, Object> putProjectAcl(UUID projectCatalogId, Map<String, Object> body,
                                             UUID tenantId, String actor) {
        DtProjectCatalogEntity project = projectCatalogRepository.findById(projectCatalogId)
                .orElseThrow(() -> new IllegalArgumentException("DT catalog project not found"));
        if (body == null || body.get("teamId") == null) {
            throw new IllegalArgumentException("teamId required");
        }
        UUID teamId = UUID.fromString(String.valueOf(body.get("teamId")));
        DtTeamCatalogEntity team = teamRepository.findById(teamId)
                .orElseThrow(() -> new IllegalArgumentException("DT team not found"));
        String role = body.get("role") == null ? "VIEW" : String.valueOf(body.get("role")).trim().toUpperCase(Locale.ROOT);
        if (!ROLES.contains(role)) {
            throw new IllegalArgumentException("role must be one of " + ROLES);
        }
        String source = body.get("source") == null ? "MANUAL" : String.valueOf(body.get("source"));

        DtProjectAclEntity e = (tenantId == null
                ? aclRepository.findByProjectCatalogIdAndTeamId(projectCatalogId, teamId)
                : aclRepository.findByTenantIdAndProjectCatalogIdAndTeamId(tenantId, projectCatalogId, teamId))
                .orElseGet(DtProjectAclEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setProjectCatalogId(projectCatalogId);
            e.setTeamId(teamId);
        }
        e.setTenantId(tenantId);
        e.setRole(role);
        e.setSource(source);
        e.setUpdatedAt(Instant.now());
        aclRepository.save(e);

        recordRun(tenantId, "acl", false, 0, 0, 1, null, actor);
        auditService.record("DT_PROJECT_ACL", actor, "DtProjectAcl", e.getId().toString(),
                project.getName() + "→" + team.getName() + ":" + role, tenantId);

        Map<String, Object> out = aclView(e);
        out.put("projectName", project.getName());
        out.put("teamName", team.getName());
        out.put("cue", "DT project ACL upserted");
        return out;
    }

    @Transactional
    public Map<String, Object> seedAclDemo(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        // ensure teams + projects exist
        if (teamsFor(tenantId).isEmpty()) {
            syncTeams(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        if (projectsFor(tenantId).isEmpty()) {
            // minimal seed via project catalog rows matching Wave 80 UUIDs
            seedMinimalProjects(tenantId);
        }
        List<DtTeamCatalogEntity> teams = teamsFor(tenantId);
        List<DtProjectCatalogEntity> projects = projectsFor(tenantId);
        if (teams.isEmpty() || projects.isEmpty()) {
            throw new IllegalStateException("Need teams and projects to seed ACL demo");
        }

        String[] roles = {"VIEW", "ANALYZE", "PORTFOLIO_MANAGEMENT"};
        List<Map<String, Object>> items = new ArrayList<>();
        int upserted = 0;
        for (int i = 0; i < Math.min(3, Math.min(teams.size(), projects.size())); i++) {
            Map<String, Object> put = new LinkedHashMap<>();
            put.put("teamId", teams.get(i).getId().toString());
            put.put("role", roles[i % roles.length]);
            put.put("source", "SEED");
            if (dryRun) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("projectCatalogId", projects.get(i).getId().toString());
                row.put("teamId", teams.get(i).getId().toString());
                row.put("role", roles[i % roles.length]);
                row.put("wouldUpsert", true);
                items.add(row);
            } else {
                items.add(putProjectAcl(projects.get(i).getId(), put, tenantId, actor));
                upserted++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("items", items);
        out.put("cue", dryRun ? "ACL seed dry-run" : "ACL demo seeded across first projects/teams");
        return out;
    }

    private void seedMinimalProjects(UUID tenantId) {
        Object[][] rows = {
                {"11111111-1111-1111-1111-111111111111", "acme-frontend", "1.2.0"},
                {"22222222-2222-2222-2222-222222222222", "acme-backend", "2.0.1"},
                {"33333333-3333-3333-3333-333333333333", "acme-worker", "0.9.0"},
        };
        for (Object[] r : rows) {
            String uuid = String.valueOf(r[0]);
            DtProjectCatalogEntity e = (tenantId == null
                    ? projectCatalogRepository.findByDtProjectUuid(uuid)
                    : projectCatalogRepository.findByTenantIdAndDtProjectUuid(tenantId, uuid))
                    .orElseGet(DtProjectCatalogEntity::new);
            if (e.getId() == null) {
                e.setId(UUID.randomUUID());
                e.setCreatedAt(Instant.now());
                e.setDtProjectUuid(uuid);
            }
            e.setTenantId(tenantId);
            e.setName(String.valueOf(r[1]));
            e.setVersion(String.valueOf(r[2]));
            e.setClassifier("APPLICATION");
            e.setActive(true);
            e.setSource("SEED");
            e.setSyncedAt(Instant.now());
            e.setUpdatedAt(Instant.now());
            projectCatalogRepository.save(e);
        }
    }

    private DtTeamCatalogEntity upsertTeam(UUID tenantId, Map<String, Object> c, String source) {
        String uuid = String.valueOf(c.get("dtTeamUuid"));
        DtTeamCatalogEntity e = (tenantId == null
                ? teamRepository.findByDtTeamUuid(uuid)
                : teamRepository.findByTenantIdAndDtTeamUuid(tenantId, uuid))
                .orElseGet(DtTeamCatalogEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setDtTeamUuid(uuid);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", uuid)));
        Object perms = c.get("permissions");
        try {
            e.setPermissionsJson(perms == null ? "[]" : mapper.writeValueAsString(perms));
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
            e.setPermissionsJson("[]");
        }
        e.setSource(source);
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e = teamRepository.save(e);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> members = c.get("members") instanceof List<?> list
                ? (List<Map<String, Object>>) list : List.of();
        // replace members for this team on sync
        memberRepository.deleteByTeamId(e.getId());
        for (Map<String, Object> m : members) {
            DtTeamMemberEntity mem = new DtTeamMemberEntity();
            mem.setId(UUID.randomUUID());
            mem.setTenantId(tenantId);
            mem.setTeamId(e.getId());
            mem.setUsername(String.valueOf(m.getOrDefault("username", "user")));
            mem.setEmail(m.get("email") == null ? null : String.valueOf(m.get("email")));
            mem.setSource(source);
            mem.setCreatedAt(Instant.now());
            memberRepository.save(mem);
        }
        return e;
    }

    private DtNotificationRuleEntity upsertNotification(UUID tenantId, Map<String, Object> c, String source) {
        String uuid = String.valueOf(c.get("dtRuleUuid"));
        DtNotificationRuleEntity e = (tenantId == null
                ? notificationRepository.findByDtRuleUuid(uuid)
                : notificationRepository.findByTenantIdAndDtRuleUuid(tenantId, uuid))
                .orElseGet(DtNotificationRuleEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setDtRuleUuid(uuid);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", uuid)));
        e.setPublisher(c.get("publisher") == null ? "WEBHOOK" : String.valueOf(c.get("publisher")));
        e.setScope(c.get("scope") == null ? "PORTFOLIO" : String.valueOf(c.get("scope")));
        e.setTriggerType(String.valueOf(c.getOrDefault("triggerType", "NEW_VULNERABLE_DEPENDENCY")));
        e.setEnabled(c.get("enabled") == null || Boolean.parseBoolean(String.valueOf(c.get("enabled"))));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return notificationRepository.save(e);
    }

    private List<Map<String, Object>> seedTeams(int limit) {
        Object[][] rows = {
                {"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "AppSec Reviewers",
                        List.of("VIEW_PORTFOLIO", "VULNERABILITY_ANALYSIS"),
                        List.of(Map.of("username", "alice", "email", "alice@example.com"),
                                Map.of("username", "bob", "email", "bob@example.com"))},
                {"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "Platform Engineers",
                        List.of("VIEW_PORTFOLIO", "BOM_UPLOAD"),
                        List.of(Map.of("username", "carol", "email", "carol@example.com"))},
                {"cccccccc-cccc-cccc-cccc-cccccccccccc", "Security Champions",
                        List.of("VIEW_PORTFOLIO", "POLICY_MANAGEMENT"),
                        List.of(Map.of("username", "dave", "email", "dave@example.com"),
                                Map.of("username", "erin", "email", "erin@example.com"))},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dtTeamUuid", r[0]);
            m.put("name", r[1]);
            m.put("permissions", r[2]);
            m.put("members", r[3]);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedNotifications(int limit) {
        Object[][] rows = {
                {"dddddddd-dddd-dddd-dddd-dddddddddddd", "New vuln Slack", "SLACK", "PORTFOLIO",
                        "NEW_VULNERABLE_DEPENDENCY"},
                {"eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", "Policy violation email", "EMAIL", "PORTFOLIO",
                        "POLICY_VIOLATION"},
                {"ffffffff-ffff-ffff-ffff-ffffffffffff", "Bom ingested webhook", "WEBHOOK", "PROJECT",
                        "BOM_CONSUMED"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dtRuleUuid", r[0]);
            m.put("name", r[1]);
            m.put("publisher", r[2]);
            m.put("scope", r[3]);
            m.put("triggerType", r[4]);
            m.put("enabled", true);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchDtTeams(String base, String key, int limit) throws Exception {
        String url = base.replaceAll("/+$", "") + "/api/v1/team";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("X-Api-Key", key)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("DT teams " + resp.statusCode());
        }
        JsonNode arr = mapper.readTree(resp.body());
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dtTeamUuid", n.path("uuid").asText());
            m.put("name", n.path("name").asText("team"));
            List<String> perms = new ArrayList<>();
            if (n.path("permissions").isArray()) {
                for (JsonNode p : n.path("permissions")) {
                    perms.add(p.isTextual() ? p.asText() : p.path("name").asText());
                }
            }
            m.put("permissions", perms);
            List<Map<String, Object>> members = new ArrayList<>();
            JsonNode memNode = n.path("users");
            if (!memNode.isArray()) memNode = n.path("members");
            if (memNode.isArray()) {
                for (JsonNode u : memNode) {
                    members.add(Map.of(
                            "username", u.path("username").asText(u.path("name").asText("user")),
                            "email", u.path("email").asText("")));
                }
            }
            m.put("members", members);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchDtNotifications(String base, String key, int limit) throws Exception {
        String url = base.replaceAll("/+$", "") + "/api/v1/notification/rule";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("X-Api-Key", key)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("DT notifications " + resp.statusCode());
        }
        JsonNode arr = mapper.readTree(resp.body());
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("dtRuleUuid", n.path("uuid").asText());
            m.put("name", n.path("name").asText("rule"));
            m.put("publisher", n.path("publisher").path("name").asText(
                    n.path("publisher").asText("WEBHOOK")));
            m.put("scope", n.path("scope").asText("PORTFOLIO"));
            String trigger = "NEW_VULNERABLE_DEPENDENCY";
            if (n.path("triggerType").isTextual()) {
                trigger = n.path("triggerType").asText();
            } else if (n.path("notifyOn").isArray() && n.path("notifyOn").size() > 0) {
                trigger = n.path("notifyOn").get(0).asText();
            }
            m.put("triggerType", trigger);
            m.put("enabled", n.path("enabled").asBoolean(true));
            out.add(m);
        }
        return out;
    }

    private Map<String, Object> teamView(DtTeamCatalogEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("dtTeamUuid", e.getDtTeamUuid());
        m.put("name", e.getName());
        m.put("permissionsJson", e.getPermissionsJson());
        m.put("localGroup", e.getLocalGroup());
        m.put("bound", e.getLocalGroup() != null && !e.getLocalGroup().isBlank());
        m.put("memberCount", e.getId() == null ? 0 : memberRepository.countByTeamId(e.getId()));
        List<Map<String, Object>> members = new ArrayList<>();
        if (e.getId() != null) {
            for (DtTeamMemberEntity mem : memberRepository.findByTeamIdOrderByUsernameAsc(e.getId())) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("username", mem.getUsername());
                row.put("email", mem.getEmail());
                members.add(row);
            }
        }
        m.put("members", members);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> notificationView(DtNotificationRuleEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("dtRuleUuid", e.getDtRuleUuid());
        m.put("name", e.getName());
        m.put("publisher", e.getPublisher());
        m.put("scope", e.getScope());
        m.put("triggerType", e.getTriggerType());
        m.put("localEvent", mapTriggerToLocalEvent(e.getTriggerType()));
        m.put("enabled", e.isEnabled());
        m.put("localChannelId", e.getLocalChannelId() == null ? null : e.getLocalChannelId().toString());
        m.put("bound", e.getLocalChannelId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> aclView(DtProjectAclEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("projectCatalogId", e.getProjectCatalogId().toString());
        m.put("teamId", e.getTeamId().toString());
        m.put("role", e.getRole());
        m.put("source", e.getSource());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private List<DtTeamCatalogEntity> teamsFor(UUID tenantId) {
        if (tenantId == null) return teamRepository.findAllByOrderByNameAsc();
        List<DtTeamCatalogEntity> t = teamRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return teamRepository.findAllByOrderByNameAsc();
    }

    private List<DtNotificationRuleEntity> notificationsFor(UUID tenantId) {
        if (tenantId == null) return notificationRepository.findAllByOrderByNameAsc();
        List<DtNotificationRuleEntity> t = notificationRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return notificationRepository.findAllByOrderByNameAsc();
    }

    private List<DtProjectCatalogEntity> projectsFor(UUID tenantId) {
        if (tenantId == null) return projectCatalogRepository.findAllByOrderByNameAsc();
        List<DtProjectCatalogEntity> t = projectCatalogRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return projectCatalogRepository.findAllByOrderByNameAsc();
    }

    private UUID firstEnabledChannelId() {
        for (NotificationChannelEntity ch : channelRepository.findByEnabledTrue()) {
            return ch.getId();
        }
        return null;
    }

    private static String mapTriggerToLocalEvent(String trigger) {
        if (trigger == null) return "dt.notification";
        return switch (trigger.toUpperCase(Locale.ROOT)) {
            case "NEW_VULNERABLE_DEPENDENCY", "NEW_VULNERABILITY" -> "finding.created";
            case "POLICY_VIOLATION" -> "policy.violation";
            case "BOM_CONSUMED", "BOM_PROCESSED" -> "sbom.ingested";
            case "PROJECT_AUDIT_CHANGE" -> "audit.change";
            default -> "dt." + trigger.toLowerCase(Locale.ROOT);
        };
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted,
                           int pulled, int bound, String error, String actor) {
        DtSyncRunEntity r = new DtSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPulled(pulled);
        r.setBound(bound);
        r.setError(error);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private static String slug(String name) {
        if (name == null || name.isBlank()) return "group";
        return name.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-")
                .replaceAll("^-|-$", "");
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
