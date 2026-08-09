package com.vulnscan.engine.cspm;

import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 379 — Steampipe saved posture queries lite.
 * Seeded SQL catalog + dry-run result cues — not live Steampipe / not Turbot Powerpipe SaaS.
 */
@Service
public class SteampipeQueryService {

    public static final String CUE =
            "Steampipe query lite — seeded SQL posture catalog; not live Steampipe / not Powerpipe SaaS";

    private final AuditService auditService;
    private final ConcurrentHashMap<String, Map<String, Object>> queries = new ConcurrentHashMap<>();

    public SteampipeQueryService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        List<Map<String, Object>> seeded = forceSeed ? seed() : List.of();
        if (!dryRun && forceSeed) {
            for (Map<String, Object> q : seeded) queries.put(String.valueOf(q.get("id")), q);
            auditService.record("STEAMPIPE_SYNC", actor, "Steampipe", "seed",
                    "queries=" + seeded.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("seeded", seeded.size());
        out.put("queries", dryRun ? seeded : new ArrayList<>(queries.values()));
        out.put("wave", 379);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> listQueries(UUID tenantId) {
        if (queries.isEmpty()) {
            for (Map<String, Object> q : seed()) queries.putIfAbsent(String.valueOf(q.get("id")), q);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", queries.size());
        out.put("queries", new ArrayList<>(queries.values()));
        out.put("wave", 379);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> query(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        if (queries.isEmpty()) {
            sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
        }
        String id = body != null && body.get("queryId") != null
                ? String.valueOf(body.get("queryId")).trim() : "aws_public_s3";
        Map<String, Object> q = queries.get(id);
        if (q == null) {
            q = queries.values().stream().findFirst().orElse(seed().get(0));
        }
        List<Map<String, Object>> rows = sampleRows(String.valueOf(q.get("id")));
        if (!dryRun) {
            auditService.record("STEAMPIPE_QUERY", actor, "Steampipe", id,
                    "rows=" + rows.size(), tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("query", q);
        out.put("rowCount", rows.size());
        out.put("rows", rows);
        out.put("executedAt", Instant.now().toString());
        out.put("wave", 379);
        out.put("cue", CUE);
        return out;
    }

    private static List<Map<String, Object>> seed() {
        List<Map<String, Object>> list = new ArrayList<>();
        list.add(q("aws_public_s3", "AWS",
                "select name, bucket_policy_is_public from aws_s3_bucket where bucket_policy_is_public"));
        list.add(q("aws_sg_ssh_open", "AWS",
                "select group_id, group_name from aws_vpc_security_group_rule where cidr_ipv4 = '0.0.0.0/0'"));
        list.add(q("azure_nsg_rdp", "AZURE",
                "select name from azure_network_security_group where access = 'Allow' and destination_port_range = '3389'"));
        list.add(q("gcp_sa_keys", "GCP",
                "select name from gcp_service_account_key where key_type = 'USER_MANAGED'"));
        return list;
    }

    private static Map<String, Object> q(String id, String provider, String sql) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("provider", provider);
        m.put("sql", sql);
        m.put("source", "SEED");
        return m;
    }

    private static List<Map<String, Object>> sampleRows(String queryId) {
        List<Map<String, Object>> rows = new ArrayList<>();
        String q = queryId == null ? "" : queryId.toLowerCase(Locale.ROOT);
        if (q.contains("s3")) {
            rows.add(Map.of("name", "lab-public-logs", "bucket_policy_is_public", true, "severity", "HIGH"));
            rows.add(Map.of("name", "lab-artifacts", "bucket_policy_is_public", true, "severity", "MEDIUM"));
        } else if (q.contains("sg") || q.contains("nsg")) {
            rows.add(Map.of("group_id", "sg-0abc", "group_name", "bastion-open", "severity", "CRITICAL"));
        } else {
            rows.add(Map.of("name", "sa-ci-deploy", "key_type", "USER_MANAGED", "severity", "HIGH"));
        }
        return rows;
    }
}
