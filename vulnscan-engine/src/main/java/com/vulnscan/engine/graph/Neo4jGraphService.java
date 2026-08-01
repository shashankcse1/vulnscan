package com.vulnscan.engine.graph;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.GraphSyncStateEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.repository.GraphSyncStateRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import org.neo4j.driver.AuthTokens;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Record;
import org.neo4j.driver.Result;
import org.neo4j.driver.Session;
import org.neo4j.driver.Value;
import org.neo4j.driver.Values;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Wave 35 — optional Neo4j Cypher backend. Relational SQL graph remains the default;
 * when enabled, inventory nodes/edges sync into Neo4j for read-only Cypher.
 */
@Service
public class Neo4jGraphService implements AutoCloseable {

    private final VulnScanProperties properties;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final GraphSyncStateRepository syncStateRepository;
    private final AuditService auditService;
    private final AtomicReference<Driver> driverRef = new AtomicReference<>();

    public Neo4jGraphService(VulnScanProperties properties,
                             CloudAssetRepository assetRepository,
                             CloudAssetEdgeRepository edgeRepository,
                             GraphSyncStateRepository syncStateRepository,
                             AuditService auditService) {
        this.properties = properties;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.syncStateRepository = syncStateRepository;
        this.auditService = auditService;
    }

    public boolean isEnabled() {
        return properties.getGraph().getNeo4j().isEnabled()
                && properties.getGraph().getNeo4j().getUri() != null
                && !properties.getGraph().getNeo4j().getUri().isBlank();
    }

    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        var cfg = properties.getGraph().getNeo4j();
        m.put("enabled", isEnabled());
        m.put("uri", maskUri(cfg.getUri()));
        m.put("syncOnEnrich", cfg.isSyncOnEnrich());
        GraphSyncStateEntity st = syncStateRepository.findFirstByBackendOrderByUpdatedAtDesc("neo4j").orElse(null);
        if (st != null) {
            m.put("lastSyncedAt", st.getLastSyncedAt() == null ? null : st.getLastSyncedAt().toString());
            m.put("nodeCount", st.getNodeCount());
            m.put("edgeCount", st.getEdgeCount());
            m.put("lastError", st.getLastError());
        } else {
            m.put("lastSyncedAt", null);
            m.put("nodeCount", 0);
            m.put("edgeCount", 0);
            m.put("lastError", null);
        }
        m.put("cue", isEnabled()
                ? "Neo4j Cypher backend armed — POST /inventory/graph/neo4j/sync then /cypher"
                : "Neo4j disabled — SQL Cypher-lite remains default (set VULNSCAN_NEO4J_ENABLED=true)");
        return m;
    }

    @Transactional
    public Map<String, Object> sync(String actor) {
        if (!isEnabled()) {
            throw new IllegalStateException("Neo4j is not enabled (VULNSCAN_NEO4J_ENABLED)");
        }
        List<CloudAssetEntity> assets = assetRepository.findAll();
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll();
        int nodes = 0;
        int edgeCount = 0;
        String err = null;
        try (Driver driver = openDriver(); Session session = driver.session()) {
            session.run("MATCH (n:VsAsset) DETACH DELETE n");
            for (CloudAssetEntity a : assets) {
                session.run("""
                        MERGE (n:VsAsset {id: $id})
                        SET n.name = $name, n.type = $type, n.provider = $provider,
                            n.public = $public, n.region = $region, n.accountId = $accountId,
                            n.externalId = $externalId, n.tenantId = $tenantId
                        """,
                        Values.parameters(
                                "id", a.getId().toString(),
                                "name", nullToEmpty(a.getName()),
                                "type", nullToEmpty(a.getAssetType()),
                                "provider", nullToEmpty(a.getProvider()),
                                "public", a.isPublicExposure(),
                                "region", nullToEmpty(a.getRegion()),
                                "accountId", nullToEmpty(a.getAccountId()),
                                "externalId", nullToEmpty(a.getExternalId()),
                                "tenantId", a.getTenantId() == null ? "" : a.getTenantId().toString()));
                nodes++;
            }
            for (CloudAssetEdgeEntity e : edges) {
                session.run("""
                        MATCH (a:VsAsset {id: $from}), (b:VsAsset {id: $to})
                        MERGE (a)-[r:RELATED {relation: $rel}]->(b)
                        """,
                        Values.parameters(
                                "from", e.getFromAssetId().toString(),
                                "to", e.getToAssetId().toString(),
                                "rel", nullToEmpty(e.getRelation())));
                edgeCount++;
            }
        } catch (Exception ex) {
            err = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
            if (err.length() > 1000) err = err.substring(0, 1000);
        }
        GraphSyncStateEntity st = syncStateRepository.findFirstByBackendOrderByUpdatedAtDesc("neo4j")
                .orElseGet(() -> {
                    GraphSyncStateEntity n = new GraphSyncStateEntity();
                    n.setId(UUID.randomUUID());
                    n.setBackend("neo4j");
                    return n;
                });
        Instant now = Instant.now();
        st.setUpdatedAt(now);
        st.setLastError(err);
        if (err == null) {
            st.setLastSyncedAt(now);
            st.setNodeCount(nodes);
            st.setEdgeCount(edgeCount);
        }
        syncStateRepository.save(st);
        auditService.record("NEO4J_SYNC", actor == null ? "system" : actor, "GraphSync",
                st.getId().toString(), err == null ? "ok nodes=" + nodes : "error=" + err);
        Map<String, Object> out = status();
        out.put("synced", err == null);
        out.put("error", err);
        return out;
    }

    /**
     * Read-only Cypher: only MATCH / RETURN / WITH / UNWIND / ORDER / LIMIT / SKIP / WHERE / AS.
     */
    public Map<String, Object> runCypher(String query, Map<String, Object> params) {
        if (!isEnabled()) {
            throw new IllegalStateException("Neo4j is not enabled (VULNSCAN_NEO4J_ENABLED)");
        }
        String q = query == null ? "" : query.trim();
        if (q.isBlank()) throw new IllegalArgumentException("query is required");
        assertReadOnly(q);
        Map<String, Object> p = params == null ? Map.of() : params;
        List<Map<String, Object>> rows = new ArrayList<>();
        try (Driver driver = openDriver(); Session session = driver.session()) {
            Result result = session.run(q, p);
            while (result.hasNext()) {
                Record rec = result.next();
                Map<String, Object> row = new LinkedHashMap<>();
                for (String key : rec.keys()) {
                    row.put(key, valueToPlain(rec.get(key)));
                }
                rows.add(row);
                if (rows.size() >= 500) break;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("backend", "neo4j");
        out.put("rowCount", rows.size());
        out.put("rows", rows);
        out.put("cue", "Read-only Cypher over synced VsAsset nodes");
        return out;
    }

    static void assertReadOnly(String query) {
        String upper = query.toUpperCase(Locale.ROOT);
        for (String bad : List.of("CREATE ", "MERGE ", "DELETE ", "DETACH ", "SET ", "REMOVE ",
                "DROP ", "CALL ", "LOAD ", "FOREACH ", "USING ", "ALTER ", "GRANT ", "REVOKE ")) {
            if (upper.contains(bad)) {
                throw new IllegalArgumentException("Write/admin Cypher clauses are not allowed: " + bad.trim());
            }
        }
        if (!(upper.startsWith("MATCH") || upper.startsWith("RETURN") || upper.startsWith("WITH")
                || upper.startsWith("UNWIND") || upper.startsWith("OPTIONAL"))) {
            throw new IllegalArgumentException("Cypher must start with MATCH/RETURN/WITH/UNWIND/OPTIONAL");
        }
    }

    private Driver openDriver() {
        Driver existing = driverRef.get();
        if (existing != null) {
            // Prefer short-lived drivers for sync to avoid stale auth; keep null for simplicity.
        }
        var cfg = properties.getGraph().getNeo4j();
        String user = cfg.getUsername() == null ? "neo4j" : cfg.getUsername();
        String pass = cfg.getPassword() == null ? "" : cfg.getPassword();
        return GraphDatabase.driver(cfg.getUri(), AuthTokens.basic(user, pass));
    }

    private static Object valueToPlain(Value v) {
        if (v == null || v.isNull()) return null;
        if (v.type().name().equals("NODE")) {
            Map<String, Object> m = new LinkedHashMap<>(v.asNode().asMap());
            m.put("_labels", v.asNode().labels());
            return m;
        }
        if (v.type().name().equals("RELATIONSHIP")) {
            Map<String, Object> m = new LinkedHashMap<>(v.asRelationship().asMap());
            m.put("_type", v.asRelationship().type());
            return m;
        }
        if (v.type().name().equals("LIST")) {
            List<Object> list = new ArrayList<>();
            for (Value item : v.values()) list.add(valueToPlain(item));
            return list;
        }
        return v.asObject();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static String maskUri(String uri) {
        if (uri == null || uri.isBlank()) return "";
        return uri.replaceAll("://([^:/@]+)(:[^@]+)?@", "://***@");
    }

    @Override
    public void close() {
        Driver d = driverRef.getAndSet(null);
        if (d != null) d.close();
    }
}
