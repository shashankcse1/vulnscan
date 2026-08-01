package com.vulnscan.engine.fix;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AutoPrConfigEntity;
import com.vulnscan.core.entity.GithubOrgEntity;
import com.vulnscan.core.repository.AutoPrConfigRepository;
import com.vulnscan.core.repository.GithubOrgRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 78 — Dependabot multi-org lite (org catalog, allowlist, preview-by-org).
 * Complements Wave 54 multi-repo + Wave 63 alerts without full multi-org SaaS.
 */
@Service
public class MultiOrgAutoPrService {

    private static final int MAX_ORGS = 40;
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final GithubOrgRepository orgRepository;
    private final AutoPrConfigRepository configRepository;
    private final ContinuousAutoPrService continuousAutoPrService;
    private final AuditService auditService;

    public MultiOrgAutoPrService(GithubOrgRepository orgRepository,
                                 AutoPrConfigRepository configRepository,
                                 ContinuousAutoPrService continuousAutoPrService,
                                 AuditService auditService) {
        this.orgRepository = orgRepository;
        this.configRepository = configRepository;
        this.continuousAutoPrService = continuousAutoPrService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listOrgs(UUID tenantId) {
        List<GithubOrgEntity> rows = orgsFor(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (GithubOrgEntity e : rows) items.add(orgView(e));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("orgs", items);
        out.put("allowlist", resolveOrgAllowlist(tenantId));
        out.put("cue", "GitHub org catalog — Dependabot multi-org lite (Wave 78)");
        return out;
    }

    @Transactional
    public Map<String, Object> putOrgs(Object raw, UUID tenantId, String actor) {
        List<Map<String, Object>> wanted = normalizeOrgs(raw);
        // replace catalog for tenant
        for (GithubOrgEntity existing : orgsFor(tenantId)) {
            orgRepository.delete(existing);
        }
        List<Map<String, Object>> saved = new ArrayList<>();
        for (Map<String, Object> o : wanted) {
            saved.add(orgView(upsertOrg(tenantId, o, "PUT")));
        }
        persistAllowlist(tenantId, saved, actor);
        auditService.record("AUTO_PR_ORGS", actor, "GithubOrg", null, "count=" + saved.size(), tenantId);
        Map<String, Object> out = listOrgs(tenantId);
        out.put("saved", true);
        out.put("cue", "Org catalog replaced + allowlist synced");
        return out;
    }

    @Transactional
    public Map<String, Object> addOrg(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> one = normalizeOneOrg(body);
        if (one == null) throw new IllegalArgumentException("orgLogin required");
        if (orgsFor(tenantId).size() >= MAX_ORGS) {
            throw new IllegalArgumentException("At most " + MAX_ORGS + " orgs");
        }
        GithubOrgEntity saved = upsertOrg(tenantId, one, "ADD");
        List<Map<String, Object>> allow = new ArrayList<>(resolveOrgAllowlist(tenantId));
        boolean have = allow.stream().anyMatch(a ->
                String.valueOf(one.get("orgLogin")).equalsIgnoreCase(String.valueOf(a.get("orgLogin"))));
        if (!have) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("orgLogin", one.get("orgLogin"));
            row.put("enabled", true);
            allow.add(row);
            persistAllowlist(tenantId, allow, actor);
        }
        Map<String, Object> out = listOrgs(tenantId);
        out.put("added", saved.getOrgLogin());
        out.put("cue", "Org added to multi-org catalog");
        return out;
    }

    @Transactional
    public Map<String, Object> removeOrg(String orgLogin, UUID tenantId, String actor) {
        if (orgLogin == null || orgLogin.isBlank()) {
            throw new IllegalArgumentException("orgLogin query param required");
        }
        String key = orgLogin.trim().toLowerCase(Locale.ROOT);
        boolean removed = false;
        for (GithubOrgEntity e : orgsFor(tenantId)) {
            if (key.equals(e.getOrgLogin().toLowerCase(Locale.ROOT))) {
                orgRepository.delete(e);
                removed = true;
            }
        }
        List<Map<String, Object>> allow = new ArrayList<>(resolveOrgAllowlist(tenantId));
        allow.removeIf(a -> key.equals(String.valueOf(a.get("orgLogin")).toLowerCase(Locale.ROOT)));
        persistAllowlist(tenantId, allow, actor);
        Map<String, Object> out = listOrgs(tenantId);
        out.put("removed", removed);
        out.put("orgLogin", orgLogin.trim());
        out.put("cue", removed ? "Org removed from catalog" : "Org not found");
        return out;
    }

    /**
     * Sync org metadata (forceSeed lab) and optionally merge sample/discovered repos into Wave 54 targets.
     */
    @Transactional
    public Map<String, Object> syncOrgs(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirm = body != null && Boolean.parseBoolean(String.valueOf(body.get("confirmAction")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean mergeRepos = body != null && Boolean.parseBoolean(String.valueOf(body.get("mergeRepos")));

        List<String> orgNames = new ArrayList<>();
        if (body != null && body.get("org") != null && !String.valueOf(body.get("org")).isBlank()) {
            orgNames.add(String.valueOf(body.get("org")).trim());
        }
        if (body != null && body.get("orgs") instanceof List<?> list) {
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) orgNames.add(String.valueOf(o).trim());
            }
        }
        if (orgNames.isEmpty()) {
            for (GithubOrgEntity e : orgsFor(tenantId)) {
                if (e.isEnabled()) orgNames.add(e.getOrgLogin());
            }
        }
        if (orgNames.isEmpty() || forceSeed) {
            if (orgNames.isEmpty()) orgNames.addAll(List.of("acme", "widgets"));
        }

        List<Map<String, Object>> candidates = new ArrayList<>();
        List<Map<String, Object>> repoCandidates = new ArrayList<>();
        for (String login : orgNames) {
            String org = login.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9-]", "");
            if (org.isBlank()) continue;
            List<String> repos = seedReposForOrg(org);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("orgLogin", org);
            row.put("displayName", org.substring(0, 1).toUpperCase(Locale.ROOT) + org.substring(1));
            row.put("repoCount", repos.size());
            row.put("repos", repos);
            row.put("enabled", true);
            row.put("autoPrEnabled", true);
            row.put("alertSyncEnabled", true);
            row.put("source", forceSeed || dryRun ? "seed" : "sync");
            candidates.add(row);
            for (String r : repos) {
                Map<String, Object> rr = new LinkedHashMap<>();
                rr.put("ownerRepo", r);
                rr.put("baseBranch", "main");
                rr.put("enabled", true);
                rr.put("orgLogin", org);
                repoCandidates.add(rr);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", candidates.size());
        out.put("candidates", candidates);
        out.put("repoCandidates", repoCandidates);
        out.put("dryRun", dryRun || !confirm);
        out.put("forceSeed", forceSeed);

        if (!dryRun && confirm) {
            for (Map<String, Object> c : candidates) {
                upsertOrg(tenantId, c, "SYNC");
            }
            persistAllowlist(tenantId, candidates, actor);
            out.put("synced", candidates.size());
            if (mergeRepos && !repoCandidates.isEmpty()) {
                Map<String, Object> merged = continuousAutoPrService.putRepos(repoCandidates, tenantId, actor);
                out.put("reposMerged", merged.get("count"));
                out.put("repos", merged.get("repos"));
            }
            auditService.record("AUTO_PR_ORGS_SYNC", actor, "GithubOrg", null,
                    "orgs=" + candidates.size() + " mergeRepos=" + mergeRepos, tenantId);
            out.put("cue", "Orgs synced" + (mergeRepos ? " and repos merged into auto-PR targets" : ""));
        } else {
            out.put("cue", "Org sync dry-run — set dryRun=false + confirmAction=true"
                    + (mergeRepos ? " (+ mergeRepos) " : " ") + "to persist; forceSeed for lab");
        }
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> previewByOrg(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> multi = continuousAutoPrService.previewMulti(body == null ? Map.of() : body,
                tenantId, actor);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> byRepo = (List<Map<String, Object>>) multi.getOrDefault("byRepo", List.of());
        Set<String> allow = enabledOrgLogins(tenantId);
        Map<String, Map<String, Object>> byOrg = new LinkedHashMap<>();
        for (Map<String, Object> row : byRepo) {
            String ownerRepo = String.valueOf(row.getOrDefault("ownerRepo", ""));
            String org = orgFromOwnerRepo(ownerRepo);
            if (org == null) org = "(unknown)";
            if (!allow.isEmpty() && !allow.contains(org.toLowerCase(Locale.ROOT))) continue;
            Map<String, Object> agg = byOrg.computeIfAbsent(org, k -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("orgLogin", k);
                m.put("repoCount", 0);
                m.put("totalGroups", 0);
                m.put("byRepo", new ArrayList<Map<String, Object>>());
                return m;
            });
            agg.put("repoCount", ((Number) agg.get("repoCount")).intValue() + 1);
            int gc = row.get("groupCount") instanceof Number n ? n.intValue() : 0;
            agg.put("totalGroups", ((Number) agg.get("totalGroups")).intValue() + gc);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> repos = (List<Map<String, Object>>) agg.get("byRepo");
            repos.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orgCount", byOrg.size());
        out.put("repoCount", multi.get("repoCount"));
        out.put("totalGroups", multi.get("totalGroups"));
        out.put("byOrg", new ArrayList<>(byOrg.values()));
        out.put("cue", "Multi-org grouped-PR preview (Wave 78) — groups Wave 54 byRepo by org");
        return out;
    }

    public List<String> expandOrgRepos(List<String> orgs, UUID tenantId) {
        List<String> repos = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (String org : orgs) {
            if (org == null || org.isBlank()) continue;
            String key = org.trim().toLowerCase(Locale.ROOT);
            Optional<GithubOrgEntity> catalog = tenantId == null
                    ? orgRepository.findByOrgLoginIgnoreCase(key)
                    : orgRepository.findByTenantIdAndOrgLoginIgnoreCase(tenantId, key);
            List<String> seeded = seedReposForOrg(key);
            if (catalog.isPresent() && catalog.get().getRawJson() != null) {
                try {
                    Map<String, Object> raw = MAPPER.readValue(catalog.get().getRawJson(),
                            new TypeReference<>() {});
                    if (raw.get("repos") instanceof List<?> list) {
                        for (Object o : list) {
                            String r = String.valueOf(o);
                            if (r.contains("/") && seen.add(r.toLowerCase(Locale.ROOT))) repos.add(r);
                        }
                    }
                } catch (Exception ignored) {
                }
            }
            for (String r : seeded) {
                if (seen.add(r.toLowerCase(Locale.ROOT))) repos.add(r);
            }
        }
        // also pull Wave 54 repos matching org
        try {
            Map<String, Object> listed = continuousAutoPrService.listRepos(tenantId);
            if (listed.get("repos") instanceof List<?> list) {
                Set<String> want = new LinkedHashSet<>();
                for (String o : orgs) if (o != null) want.add(o.trim().toLowerCase(Locale.ROOT));
                for (Object o : list) {
                    if (!(o instanceof Map<?, ?> m)) continue;
                    String ownerRepo = String.valueOf(m.get("ownerRepo"));
                    String org = orgFromOwnerRepo(ownerRepo);
                    if (org != null && want.contains(org.toLowerCase(Locale.ROOT))
                            && seen.add(ownerRepo.toLowerCase(Locale.ROOT))) {
                        repos.add(ownerRepo);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return repos;
    }

    public Set<String> enabledOrgLogins(UUID tenantId) {
        Set<String> out = new LinkedHashSet<>();
        for (Map<String, Object> a : resolveOrgAllowlist(tenantId)) {
            if (Boolean.FALSE.equals(a.get("enabled"))) continue;
            out.add(String.valueOf(a.get("orgLogin")).toLowerCase(Locale.ROOT));
        }
        if (out.isEmpty()) {
            for (GithubOrgEntity e : orgsFor(tenantId)) {
                if (e.isEnabled() && e.isAutoPrEnabled()) {
                    out.add(e.getOrgLogin().toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    private List<GithubOrgEntity> orgsFor(UUID tenantId) {
        if (tenantId == null) return orgRepository.findAllByOrderByOrgLoginAsc();
        List<GithubOrgEntity> t = orgRepository.findByTenantIdOrderByOrgLoginAsc(tenantId);
        if (!t.isEmpty()) return t;
        return orgRepository.findAllByOrderByOrgLoginAsc().stream()
                .filter(e -> e.getTenantId() == null)
                .toList();
    }

    private GithubOrgEntity upsertOrg(UUID tenantId, Map<String, Object> o, String source) {
        String login = String.valueOf(o.get("orgLogin")).toLowerCase(Locale.ROOT);
        GithubOrgEntity e = (tenantId == null
                ? orgRepository.findByOrgLoginIgnoreCase(login)
                : orgRepository.findByTenantIdAndOrgLoginIgnoreCase(tenantId, login))
                .orElseGet(GithubOrgEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setOrgLogin(login);
        }
        e.setTenantId(tenantId);
        e.setDisplayName(o.get("displayName") == null ? login : String.valueOf(o.get("displayName")));
        e.setEnabled(o.get("enabled") == null || Boolean.parseBoolean(String.valueOf(o.get("enabled"))));
        e.setAutoPrEnabled(o.get("autoPrEnabled") == null
                || Boolean.parseBoolean(String.valueOf(o.get("autoPrEnabled"))));
        e.setAlertSyncEnabled(o.get("alertSyncEnabled") == null
                || Boolean.parseBoolean(String.valueOf(o.get("alertSyncEnabled"))));
        if (o.get("repoCount") instanceof Number n) e.setRepoCount(n.intValue());
        else if (o.get("repos") instanceof List<?> list) e.setRepoCount(list.size());
        try {
            Map<String, Object> raw = new LinkedHashMap<>(o);
            raw.put("source", source);
            e.setRawJson(MAPPER.writeValueAsString(raw));
        } catch (Exception ignored) {
        }
        e.setLastSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return orgRepository.save(e);
    }

    private void persistAllowlist(UUID tenantId, List<Map<String, Object>> orgs, String actor) {
        AutoPrConfigEntity cfg = configRepository.findFirstByTenantId(tenantId)
                .or(() -> configRepository.findFirstByTenantIdIsNull())
                .orElseGet(AutoPrConfigEntity::new);
        if (cfg.getId() == null) {
            cfg.setId(UUID.randomUUID());
            cfg.setTenantId(tenantId);
            cfg.setDryRun(true);
            cfg.setEnabled(false);
            cfg.setBaseBranch("main");
            cfg.setMaxPrsPerTick(5);
        }
        List<Map<String, Object>> slim = new ArrayList<>();
        for (Map<String, Object> o : orgs) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("orgLogin", String.valueOf(o.get("orgLogin")).toLowerCase(Locale.ROOT));
            row.put("enabled", o.get("enabled") == null
                    || Boolean.parseBoolean(String.valueOf(o.get("enabled"))));
            slim.add(row);
            if (slim.size() >= MAX_ORGS) break;
        }
        try {
            cfg.setOrgsJson(MAPPER.writeValueAsString(slim));
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot serialize orgs: " + e.getMessage());
        }
        cfg.setUpdatedAt(Instant.now());
        cfg.setUpdatedBy(actor);
        configRepository.save(cfg);
    }

    private List<Map<String, Object>> resolveOrgAllowlist(UUID tenantId) {
        AutoPrConfigEntity cfg = configRepository.findFirstByTenantId(tenantId)
                .or(() -> configRepository.findFirstByTenantIdIsNull())
                .orElse(null);
        if (cfg == null || cfg.getOrgsJson() == null || cfg.getOrgsJson().isBlank()) return List.of();
        try {
            return MAPPER.readValue(cfg.getOrgsJson(), new TypeReference<>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private static List<Map<String, Object>> normalizeOrgs(Object raw) {
        if (raw == null) return List.of();
        List<?> list;
        if (raw instanceof List<?> l) list = l;
        else if (raw instanceof Map<?, ?> m && m.get("orgs") instanceof List<?> l) list = l;
        else return List.of();
        List<Map<String, Object>> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Object o : list) {
            if (!(o instanceof Map<?, ?>)) {
                if (o != null && !String.valueOf(o).isBlank()) {
                    Map<String, Object> one = normalizeOneOrg(Map.of("orgLogin", String.valueOf(o)));
                    if (one != null && seen.add(String.valueOf(one.get("orgLogin")).toLowerCase(Locale.ROOT))) {
                        out.add(one);
                    }
                }
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> one = normalizeOneOrg((Map<String, Object>) o);
            if (one == null) continue;
            if (!seen.add(String.valueOf(one.get("orgLogin")).toLowerCase(Locale.ROOT))) continue;
            out.add(one);
            if (out.size() >= MAX_ORGS) break;
        }
        return out;
    }

    private static Map<String, Object> normalizeOneOrg(Map<String, Object> body) {
        if (body == null) return null;
        String login = body.get("orgLogin") != null ? String.valueOf(body.get("orgLogin")).trim()
                : (body.get("org") != null ? String.valueOf(body.get("org")).trim() : null);
        if (login == null || login.isBlank()) return null;
        login = login.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9-]", "");
        if (login.isBlank()) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("orgLogin", login);
        m.put("displayName", body.get("displayName") == null ? login : String.valueOf(body.get("displayName")));
        m.put("enabled", body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        m.put("autoPrEnabled", body.get("autoPrEnabled") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoPrEnabled"))));
        m.put("alertSyncEnabled", body.get("alertSyncEnabled") == null
                || Boolean.parseBoolean(String.valueOf(body.get("alertSyncEnabled"))));
        if (body.get("repos") instanceof List<?> list) {
            m.put("repos", list);
            m.put("repoCount", list.size());
        }
        return m;
    }

    private static List<String> seedReposForOrg(String org) {
        return List.of(org + "/frontend", org + "/backend", org + "/docs");
    }

    public static String orgFromOwnerRepo(String ownerRepo) {
        if (ownerRepo == null || !ownerRepo.contains("/")) return null;
        return ownerRepo.substring(0, ownerRepo.indexOf('/')).trim().toLowerCase(Locale.ROOT);
    }

    private static Map<String, Object> orgView(GithubOrgEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("orgLogin", e.getOrgLogin());
        m.put("displayName", e.getDisplayName());
        m.put("enabled", e.isEnabled());
        m.put("autoPrEnabled", e.isAutoPrEnabled());
        m.put("alertSyncEnabled", e.isAlertSyncEnabled());
        m.put("repoCount", e.getRepoCount());
        m.put("lastSyncedAt", e.getLastSyncedAt() == null ? null : e.getLastSyncedAt().toString());
        return m;
    }
}
