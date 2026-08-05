package com.vulnscan.engine.vex;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.OpenVexDocumentEntity;
import com.vulnscan.core.entity.OpenVexStatementEntity;
import com.vulnscan.core.entity.OpenVexSyncRunEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.OpenVexDocumentRepository;
import com.vulnscan.core.repository.OpenVexStatementRepository;
import com.vulnscan.core.repository.OpenVexSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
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
import java.util.UUID;

/**
 * Wave 106 — OpenVEX document catalog sync lite.
 * Catalog + bind + pull into suppressions via OpenVexService — not OpenVEX Hub SaaS.
 */
@Service
public class OpenVexCatalogSyncService {

    private final OpenVexDocumentRepository documentRepository;
    private final OpenVexStatementRepository statementRepository;
    private final OpenVexSyncRunRepository syncRunRepository;
    private final ApplicationRepository applicationRepository;
    private final OpenVexService openVexService;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public OpenVexCatalogSyncService(OpenVexDocumentRepository documentRepository,
                                     OpenVexStatementRepository statementRepository,
                                     OpenVexSyncRunRepository syncRunRepository,
                                     ApplicationRepository applicationRepository,
                                     OpenVexService openVexService,
                                     VulnScanProperties properties,
                                     AuditService auditService) {
        this.documentRepository = documentRepository;
        this.statementRepository = statementRepository;
        this.syncRunRepository = syncRunRepository;
        this.applicationRepository = applicationRepository;
        this.openVexService = openVexService;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listDocuments(UUID tenantId, String q, Boolean bound, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (OpenVexDocumentEntity e : docsFor(tenantId)) {
            if (bound != null) {
                boolean isBound = e.getApplicationId() != null;
                if (bound != isBound) continue;
            }
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSlug()) + " "
                        + e.getRemoteId() + " " + nullToEmpty(e.getAuthor())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(docView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "OpenVEX document catalog — sync/bind/pull-mapped (Wave 106)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listStatements(UUID tenantId, String q, UUID documentId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String stFilter = status == null || status.isBlank() ? null : status.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (OpenVexStatementEntity e : statementsFor(tenantId)) {
            if (documentId != null && (e.getDocumentId() == null || !documentId.equals(e.getDocumentId()))) continue;
            if (stFilter != null && !stFilter.equalsIgnoreCase(e.getStatus())) continue;
            if (needle != null) {
                String hay = (e.getVulnerability() + " " + nullToEmpty(e.getProductId()) + " "
                        + nullToEmpty(e.getJustification())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(statementView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "OpenVEX statement catalog (Wave 106)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<OpenVexDocumentEntity> docs = docsFor(tenantId);
        List<OpenVexStatementEntity> stmts = statementsFor(tenantId);
        int bound = 0;
        int pulled = 0;
        Instant lastSync = null;
        Map<String, Long> byStatus = new LinkedHashMap<>();
        for (OpenVexDocumentEntity e : docs) {
            if (e.getApplicationId() != null) bound++;
            if (e.getLastPulledAt() != null) pulled++;
            if (e.getSyncedAt() != null && (lastSync == null || e.getSyncedAt().isAfter(lastSync))) {
                lastSync = e.getSyncedAt();
            }
        }
        for (OpenVexStatementEntity s : stmts) {
            byStatus.merge(s.getStatus() == null ? "unknown" : s.getStatus(), 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("documents", docs.size());
        out.put("bound", bound);
        out.put("unbound", Math.max(0, docs.size() - bound));
        out.put("pulled", pulled);
        out.put("statements", stmts.size());
        out.put("byStatus", byStatus);
        out.put("seedSource", documentRepository.countBySource("SEED") + statementRepository.countBySource("SEED"));
        out.put("liveSource", documentRepository.countBySource("LIVE") + statementRepository.countBySource("LIVE"));
        out.put("lastSyncedAt", lastSync == null ? null : lastSync.toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("cue", "OpenVEX catalog summary (Wave 106)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncDocuments(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        String pullUrl = env("VULNSCAN_VEX_PULL_URL");
        if (pullUrl == null) pullUrl = env("OPENVEX_HUB_URL");
        if (pullUrl == null) pullUrl = env("VEX_CATALOG_URL");

        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && pullUrl != null && !properties.isAirGap()) {
            mode = "documents-live";
            try {
                candidates.addAll(fetchDocuments(pullUrl, limit));
            } catch (Exception ex) {
                mode = "documents-seed(live-failed)";
                candidates.addAll(seedDocuments(limit));
            }
            if (candidates.isEmpty()) {
                mode = "documents-seed(live-empty)";
                candidates.addAll(seedDocuments(limit));
            }
        } else {
            mode = forceSeed ? "documents-forceSeed" : "documents-seed(no-hub)";
            candidates.addAll(seedDocuments(limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") && !mode.contains("empty")
                    ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(docView(upsertDocument(tenantId, c, source)));
            }
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("OPENVEX_DOC_SYNC", actor, "OpenVexDocument", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "OpenVEX document sync dry-run — set dryRun:false; forceSeed for lab"
                : "OpenVEX documents synced (not OpenVEX Hub SaaS)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncStatements(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }

        if (docsFor(tenantId).isEmpty() || forceSeed) {
            syncDocuments(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<Map<String, Object>> candidates = seedStatements(limit);
        String mode = forceSeed ? "statements-forceSeed" : "statements-seed";
        // Prefer statements embedded in synced document raw_json when present
        if (!forceSeed) {
            List<Map<String, Object>> fromDocs = statementsFromDocs(tenantId, limit);
            if (!fromDocs.isEmpty()) {
                candidates = fromDocs;
                mode = "statements-derived";
            }
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = "statements-derived".equals(mode) ? "DERIVED" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(statementView(upsertStatement(tenantId, c, source)));
            }
            refreshDocCounts(tenantId);
        }

        recordRun(tenantId, mode, dryRun, dryRun ? 0 : upserted.size(), 0, 0, null, actor);
        auditService.record("OPENVEX_STMT_SYNC", actor, "OpenVexStatement", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "OpenVEX statement sync dry-run — set dryRun:false; forceSeed for lab"
                : "OpenVEX statements synced");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID documentId, Map<String, Object> body, UUID tenantId, String actor) {
        OpenVexDocumentEntity e = documentRepository.findById(documentId)
                .orElseThrow(() -> new IllegalArgumentException("OpenVEX document not found"));
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        UUID applicationId;
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        } else if (autoCreate) {
            applicationId = findOrCreateApp("openvex-" + e.getSlug(), tenantId).getId();
        } else {
            throw new IllegalArgumentException("applicationId required when autoCreate=false");
        }
        e.setApplicationId(applicationId);
        e.setUpdatedAt(Instant.now());
        documentRepository.save(e);
        recordRun(tenantId, "bind", false, 0, 0, 1, null, actor);
        auditService.record("OPENVEX_DOC_BOUND", actor, "OpenVexDocument",
                e.getId().toString(), applicationId.toString(), tenantId);

        Map<String, Object> out = docView(e);
        out.put("bound", true);
        out.put("cue", "OpenVEX document bound to local application");
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean bindApps = body == null || body.get("bindApps") == null
                || Boolean.parseBoolean(String.valueOf(body.get("bindApps")));
        int limit = 20;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 50));
        }

        if (docsFor(tenantId).isEmpty() || forceSeed) {
            syncDocuments(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }
        if (statementsFor(tenantId).isEmpty() || forceSeed) {
            syncStatements(Map.of("forceSeed", true, "dryRun", false, "limit", limit), tenantId, actor);
        }

        List<OpenVexStatementEntity> stmts = statementsFor(tenantId);
        if (stmts.size() > limit) stmts = stmts.subList(0, limit);

        List<Map<String, Object>> results = new ArrayList<>();
        int pulled = 0;
        int bound = 0;
        Instant now = Instant.now();

        if (dryRun) {
            for (OpenVexStatementEntity s : stmts) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("vulnerability", s.getVulnerability());
                row.put("status", s.getStatus());
                row.put("wouldPull", true);
                results.add(row);
            }
        } else {
            try {
                String json = buildOpenVexDocument(stmts);
                Map<String, Object> imported = openVexService.importOpenVex(json, actor);
                int created = imported.get("created") instanceof Number n ? n.intValue() : 0;
                // Count catalog statements applied to the import path (suppressions may skip unmatched CVEs)
                pulled = stmts.size();
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("imported", imported);
                row.put("statements", stmts.size());
                row.put("suppressionsCreated", created);
                results.add(row);
                for (OpenVexDocumentEntity doc : docsFor(tenantId)) {
                    doc.setLastPulledAt(now);
                    doc.setUpdatedAt(now);
                    if (bindApps && doc.getApplicationId() == null) {
                        doc.setApplicationId(findOrCreateApp("openvex-" + doc.getSlug(), tenantId).getId());
                        bound++;
                    }
                    documentRepository.save(doc);
                }
            } catch (Exception e) {
                throw new IllegalArgumentException("OpenVEX pull-mapped failed: " + e.getMessage(), e);
            }
        }

        recordRun(tenantId, dryRun ? "pull-mapped-dryRun" : "pull-mapped",
                dryRun, 0, dryRun ? 0 : pulled, bound, null, actor);
        auditService.record("OPENVEX_PULL_MAPPED", actor, "OpenVexStatement", null,
                "pulled=" + (dryRun ? 0 : pulled), tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        if (dryRun) {
            out.put("wouldPull", results.size());
        } else {
            out.put("pulled", pulled);
            out.put("bound", bound);
        }
        out.put("items", results);
        out.put("cue", dryRun
                ? "Would import catalog statements into suppressions via OpenVEX"
                : "Pulled OpenVEX catalog into local suppressions (Wave 31 import path)");
        return out;
    }

    private String buildOpenVexDocument(List<OpenVexStatementEntity> stmts) throws Exception {
        ObjectNode doc = mapper.createObjectNode();
        doc.put("@context", "https://openvex.dev/ns/v0.2.0");
        doc.put("@id", "https://vulnscan.local/vex/catalog/" + UUID.randomUUID());
        doc.put("author", "vulnscan-wave106");
        doc.put("role", "document creator");
        doc.put("timestamp", Instant.now().toString());
        doc.put("version", 1);
        ArrayNode statements = doc.putArray("statements");
        for (OpenVexStatementEntity s : stmts) {
            ObjectNode st = statements.addObject();
            ObjectNode vuln = st.putObject("vulnerability");
            vuln.put("name", s.getVulnerability());
            st.put("status", s.getStatus());
            if (s.getJustification() != null) st.put("justification", s.getJustification());
            if (s.getStatusNotes() != null) st.put("status_notes", s.getStatusNotes());
            if (s.getProductId() != null && !s.getProductId().isBlank()) {
                ArrayNode products = st.putArray("products");
                products.addObject().put("@id", s.getProductId());
            }
        }
        return mapper.writeValueAsString(doc);
    }

    private List<Map<String, Object>> fetchDocuments(String url, int limit) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(15))
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("OpenVEX hub HTTP " + resp.statusCode());
        }
        JsonNode root = mapper.readTree(resp.body());
        List<Map<String, Object>> out = new ArrayList<>();
        JsonNode items = root.path("items");
        if (!items.isArray() && root.isArray()) items = root;
        if (!items.isArray() && root.has("@id")) {
            // Single OpenVEX document
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", root.path("@id").asText("vex-live-1"));
            m.put("name", root.path("author").asText("Live OpenVEX"));
            m.put("slug", "live-openvex");
            m.put("author", root.path("author").asText("openvex"));
            m.put("role", root.path("role").asText("document creator"));
            m.put("documentUrl", url);
            m.put("raw", resp.body());
            out.add(m);
            return out;
        }
        if (!items.isArray()) return out;
        for (JsonNode n : items) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", n.path("id").asText(n.path("@id").asText("vex-" + out.size())));
            m.put("name", n.path("name").asText(n.path("author").asText("OpenVEX doc")));
            m.put("slug", n.path("slug").asText("openvex-" + out.size()));
            m.put("author", n.path("author").asText(null));
            m.put("role", n.path("role").asText("document creator"));
            m.put("documentUrl", n.path("url").asText(url));
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> statementsFromDocs(UUID tenantId, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (OpenVexDocumentEntity doc : docsFor(tenantId)) {
            if (doc.getRawJson() == null || doc.getRawJson().isBlank()) continue;
            try {
                JsonNode root = mapper.readTree(doc.getRawJson());
                JsonNode statements = root.path("statements");
                if (!statements.isArray()) continue;
                int i = 0;
                for (JsonNode st : statements) {
                    if (out.size() >= limit) return out;
                    Map<String, Object> m = new LinkedHashMap<>();
                    String vuln = st.path("vulnerability").path("name").asText("UNKNOWN");
                    m.put("remoteId", doc.getRemoteId() + "-st-" + (++i));
                    m.put("vulnerability", vuln);
                    m.put("status", st.path("status").asText("not_affected"));
                    m.put("justification", st.path("justification").asText(null));
                    m.put("statusNotes", st.path("status_notes").asText(null));
                    JsonNode products = st.path("products");
                    if (products.isArray() && !products.isEmpty()) {
                        m.put("productId", products.get(0).path("@id").asText(null));
                    }
                    m.put("documentRemoteId", doc.getRemoteId());
                    out.add(m);
                }
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private OpenVexDocumentEntity upsertDocument(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        OpenVexDocumentEntity e = (tenantId == null
                ? documentRepository.findByRemoteId(remoteId)
                : documentRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(OpenVexDocumentEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setName(String.valueOf(c.getOrDefault("name", remoteId)));
        e.setSlug(c.get("slug") == null ? null : String.valueOf(c.get("slug")));
        e.setAuthor(c.get("author") == null ? null : String.valueOf(c.get("author")));
        e.setRole(c.get("role") == null ? "document creator" : String.valueOf(c.get("role")));
        e.setDocumentUrl(c.get("documentUrl") == null ? null : String.valueOf(c.get("documentUrl")));
        e.setSource(source);
        if (c.get("raw") != null) {
            e.setRawJson(String.valueOf(c.get("raw")));
        } else {
            try {
                e.setRawJson(mapper.writeValueAsString(c));
            } catch (Exception ignored) {
            }
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return documentRepository.save(e);
    }

    private OpenVexStatementEntity upsertStatement(UUID tenantId, Map<String, Object> c, String source) {
        String remoteId = String.valueOf(c.get("remoteId"));
        OpenVexStatementEntity e = (tenantId == null
                ? statementRepository.findByRemoteId(remoteId)
                : statementRepository.findByTenantIdAndRemoteId(tenantId, remoteId))
                .orElseGet(OpenVexStatementEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setRemoteId(remoteId);
        }
        e.setTenantId(tenantId);
        e.setVulnerability(String.valueOf(c.get("vulnerability")));
        e.setStatus(String.valueOf(c.getOrDefault("status", "not_affected")));
        e.setJustification(c.get("justification") == null ? null : String.valueOf(c.get("justification")));
        e.setStatusNotes(c.get("statusNotes") == null ? null : String.valueOf(c.get("statusNotes")));
        e.setProductId(c.get("productId") == null ? null : String.valueOf(c.get("productId")));
        String docRemote = c.get("documentRemoteId") == null
                ? "vex-demo-lodash" : String.valueOf(c.get("documentRemoteId"));
        UUID docId = (tenantId == null
                ? documentRepository.findByRemoteId(docRemote)
                : documentRepository.findByTenantIdAndRemoteId(tenantId, docRemote))
                .map(OpenVexDocumentEntity::getId).orElse(null);
        e.setDocumentId(docId);
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return statementRepository.save(e);
    }

    private void refreshDocCounts(UUID tenantId) {
        for (OpenVexDocumentEntity doc : docsFor(tenantId)) {
            doc.setStatementCount((int) statementRepository.countByDocumentId(doc.getId()));
            doc.setUpdatedAt(Instant.now());
            documentRepository.save(doc);
        }
    }

    private List<Map<String, Object>> seedDocuments(int limit) {
        Object[][] rows = {
                {"vex-demo-lodash", "Lodash waiver pack", "lodash-waiver", "vulnscan-demo",
                        "document creator", "https://vulnscan.local/vex/example"},
                {"vex-demo-log4j", "Log4j not_affected pack", "log4j-vex", "vulnscan-demo",
                        "document creator", "https://vulnscan.local/vex/log4j"},
                {"vex-demo-spring", "Spring Framework VEX", "spring-vex", "acme-sec",
                        "security engineer", "https://vulnscan.local/vex/spring"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("name", r[1]);
            m.put("slug", r[2]);
            m.put("author", r[3]);
            m.put("role", r[4]);
            m.put("documentUrl", r[5]);
            // Embed a minimal OpenVEX body for statement derivation
            try {
                ObjectNode doc = mapper.createObjectNode();
                doc.put("@context", "https://openvex.dev/ns/v0.2.0");
                doc.put("@id", "https://vulnscan.local/vex/" + r[2]);
                doc.put("author", String.valueOf(r[3]));
                doc.put("role", String.valueOf(r[4]));
                doc.put("timestamp", Instant.now().toString());
                doc.put("version", 1);
                ArrayNode statements = doc.putArray("statements");
                ObjectNode st = statements.addObject();
                st.putObject("vulnerability").put("name",
                        "vex-demo-log4j".equals(r[0]) ? "CVE-2021-44228"
                                : "vex-demo-spring".equals(r[0]) ? "CVE-2022-22965" : "CVE-2021-23337");
                st.put("status", "not_affected");
                st.put("justification", "vulnerable_code_not_in_execute_path");
                st.put("status_notes", "Seed OpenVEX for Wave 106");
                st.putArray("products").addObject().put("@id",
                        "pkg:generic/" + r[2] + "@1.0.0");
                m.put("raw", mapper.writeValueAsString(doc));
            } catch (Exception ignored) {
            }
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> seedStatements(int limit) {
        Object[][] rows = {
                {"st-lodash-23337", "CVE-2021-23337", "not_affected",
                        "vulnerable_code_not_in_execute_path", "Wave 106 seed lodash",
                        "pkg:generic/lodash@4.17.20", "vex-demo-lodash"},
                {"st-log4j-44228", "CVE-2021-44228", "not_affected",
                        "component_not_present", "Log4j not on classpath",
                        "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "vex-demo-log4j"},
                {"st-spring-22965", "CVE-2022-22965", "false_positive",
                        "component_not_present", "Spring4Shell not applicable",
                        "pkg:maven/org.springframework/spring-webmvc@5.3.20", "vex-demo-spring"},
                {"st-lodash-fp", "CVE-2019-10744", "not_affected",
                        "inline_mitigations_already_exist", "Patched lodash range",
                        "pkg:generic/lodash@4.17.21", "vex-demo-lodash"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("remoteId", r[0]);
            m.put("vulnerability", r[1]);
            m.put("status", r[2]);
            m.put("justification", r[3]);
            m.put("statusNotes", r[4]);
            m.put("productId", r[5]);
            m.put("documentRemoteId", r[6]);
            out.add(m);
        }
        return out;
    }

    private ApplicationEntity findOrCreateApp(String name, UUID tenantId) {
        String appName = name == null || name.isBlank() ? "openvex" : name.trim();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (appName.equalsIgnoreCase(a.getName())
                    && (tenantId == null || a.getTenantId() == null || tenantId.equals(a.getTenantId()))) {
                return a;
            }
        }
        ApplicationEntity app = new ApplicationEntity();
        app.setId(UUID.randomUUID());
        app.setName(appName);
        app.setVersion("latest");
        app.setTenantId(tenantId);
        app.setCriticality(3);
        app.setCreatedAt(Instant.now());
        app.setOwners("openvex-catalog-sync");
        return applicationRepository.save(app);
    }

    private List<OpenVexDocumentEntity> docsFor(UUID tenantId) {
        if (tenantId == null) return documentRepository.findAllByOrderByNameAsc();
        List<OpenVexDocumentEntity> t = documentRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return documentRepository.findAllByOrderByNameAsc();
    }

    private List<OpenVexStatementEntity> statementsFor(UUID tenantId) {
        if (tenantId == null) return statementRepository.findAllByOrderBySyncedAtDescCreatedAtDesc();
        List<OpenVexStatementEntity> t = statementRepository.findByTenantIdOrderBySyncedAtDescCreatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return statementRepository.findAllByOrderBySyncedAtDescCreatedAtDesc();
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<OpenVexSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (OpenVexSyncRunEntity r : runs) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("pulled", r.getPulled());
            m.put("bound", r.getBound());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
        }
        return out;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun,
                           int upserted, int pulled, int bound, String detail, String actor) {
        OpenVexSyncRunEntity r = new OpenVexSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setPulled(pulled);
        r.setBound(bound);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        syncRunRepository.save(r);
    }

    private Map<String, Object> docView(OpenVexDocumentEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("name", e.getName());
        m.put("slug", e.getSlug());
        m.put("author", e.getAuthor());
        m.put("role", e.getRole());
        m.put("documentUrl", e.getDocumentUrl());
        m.put("statementCount", e.getStatementCount());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null);
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        m.put("lastPulledAt", e.getLastPulledAt() == null ? null : e.getLastPulledAt().toString());
        return m;
    }

    private Map<String, Object> statementView(OpenVexStatementEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("remoteId", e.getRemoteId());
        m.put("vulnerability", e.getVulnerability());
        m.put("status", e.getStatus());
        m.put("justification", e.getJustification());
        m.put("statusNotes", e.getStatusNotes());
        m.put("productId", e.getProductId());
        m.put("documentId", e.getDocumentId() == null ? null : e.getDocumentId().toString());
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String env(String key) {
        String v = System.getenv(key);
        return v == null || v.isBlank() ? null : v.trim();
    }
}
