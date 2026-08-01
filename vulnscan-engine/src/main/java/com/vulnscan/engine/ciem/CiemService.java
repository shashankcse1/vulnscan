package com.vulnscan.engine.ciem;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * CIEM: identity toxic permissions from expanded inventory policies + Access Analyzer + Access Advisor.
 */
@Service
public class CiemService {

    private final CloudAssetRepository assetRepository;
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public CiemService(CloudAssetRepository assetRepository, ProcessRunner processRunner) {
        this.assetRepository = assetRepository;
        this.processRunner = processRunner;
    }

    public List<FindingDraft> assess(String target, String profile) {
        List<FindingDraft> findings = new ArrayList<>();
        String lower = target == null ? "aws" : target.toLowerCase(Locale.ROOT).trim();
        String provider = lower.startsWith("azure") ? "azure" : lower.startsWith("gcp") ? "gcp" : "aws";

        for (CloudAssetEntity a : assetRepository.findAll()) {
            if (!provider.equalsIgnoreCase(a.getProvider())) continue;
            String type = a.getAssetType() == null ? "" : a.getAssetType().toLowerCase(Locale.ROOT);
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson();
            if (type.contains("iam") || type.contains("role") || type.contains("service-account")
                    || type.contains("user") || type.contains("principal") || type.contains("entra")
                    || type.contains("managed-identity")) {
                findings.addAll(analyzeIdentityAsset(a, meta));
            }
        }

        if ("aws".equals(provider) && processRunner.commandExists("aws")) {
            findings.addAll(awsAccessAnalyzer(profile, regionFrom(lower)));
            findings.addAll(awsAccessAdvisorUnused(profile));
        }
        if ("azure".equals(provider) && processRunner.commandExists("az")) {
            findings.addAll(azureRoleAssignments());
        }
        if ("gcp".equals(provider) && processRunner.commandExists("gcloud")) {
            findings.addAll(gcpIamBindings(projectFrom(lower)));
        }

        if (findings.isEmpty()) {
            findings.add(new FindingDraft()
                    .setTitle("CIEM assessment completed — no toxic identity findings in inventory")
                    .setDescription("Run CLOUD_INVENTORY first so IAM roles/users are present, then re-run CIEM.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setSubCategory("CIEM")
                    .setComplianceTags("CIEM|IDENTITY")
                    .setEngineUsed("builtin-ciem@0.1")
                    .setRawTool("builtin-ciem")
                    .setFingerprint("ciem|empty|" + provider));
        }
        return findings;
    }

    private List<FindingDraft> analyzeIdentityAsset(CloudAssetEntity a, String meta) {
        List<FindingDraft> out = new ArrayList<>();
        String m = meta.toLowerCase(Locale.ROOT);
        if (m.contains("\"action\":\"*\"") || m.contains("\"actions\":[\"*\"]") || m.contains("\"*:*\"")
                || m.contains("\"wildcardactions\":true")
                || (m.contains("\"effect\":\"allow\"") && m.contains("\"resource\":\"*\""))) {
            out.add(finding("Over-privileged identity: " + a.getName(), Severity.CRITICAL, a,
                    "Identity policy allows broad Action/Resource wildcards (expanded managed policies).",
                    "Replace * with least-privilege actions and resource ARNs.",
                    "IAM_WILDCARD"));
        }
        if (m.contains("administratoraccess") || m.contains("roles/owner") || m.contains("\"roledefinitionname\":\"owner\"")) {
            out.add(finding("Admin-equivalent binding: " + a.getName(), Severity.CRITICAL, a,
                    "Principal has Owner / AdministratorAccess-class privilege.",
                    "Remove standing admin; use break-glass + JIT elevation.",
                    "IAM_ADMIN"));
        }
        if (m.contains("\"principal\":\"*\"") || m.contains("\"aws\":\"*\"")) {
            out.add(finding("Public principal trust on " + a.getName(), Severity.CRITICAL, a,
                    "Trust/policy principal is wildcard (*).",
                    "Restrict principals to known accounts/roles.",
                    "IAM_PUBLIC_TRUST"));
        }
        if (m.contains("sts:assumerole") && (m.contains("arn:aws:iam::") || m.contains("\"aws\":\""))) {
            out.add(finding("Cross-account trust on " + a.getName(), Severity.HIGH, a,
                    "Role trust policy allows AssumeRole from another account/principal.",
                    "Tighten trust to specific principals; require ExternalId for partners.",
                    "IAM_CROSS_ACCOUNT"));
        }
        if (typeLooksUnused(a, m)) {
            out.add(finding("Possibly unused privileged identity: " + a.getName(), Severity.MEDIUM, a,
                    "No recent activity markers in metadata while privilege is high.",
                    "Review last-used timestamps; disable unused roles/keys.",
                    "IAM_UNUSED"));
        }
        return out;
    }

    private boolean typeLooksUnused(CloudAssetEntity a, String metaLower) {
        if (!(metaLower.contains("administrator") || metaLower.contains("\"action\":\"*\"")
                || metaLower.contains("roles/owner"))) {
            return false;
        }
        return metaLower.contains("\"passwordlastused\":null")
                || metaLower.contains("\"accesskey1lastuseddate\":null")
                || metaLower.contains("\"rolelastused\":null")
                || metaLower.contains("\"lastused\":null");
    }

    private List<FindingDraft> awsAccessAdvisorUnused(String profile) {
        List<FindingDraft> out = new ArrayList<>();
        int checked = 0;
        for (CloudAssetEntity a : assetRepository.findAll()) {
            if (!"aws".equalsIgnoreCase(a.getProvider())) continue;
            if (!"iam-role".equalsIgnoreCase(a.getAssetType())) continue;
            String meta = a.getMetadataJson() == null ? "" : a.getMetadataJson().toLowerCase(Locale.ROOT);
            boolean privileged = meta.contains("administratoraccess") || meta.contains("\"wildcardactions\":true")
                    || meta.contains("\"action\":\"*\"");
            if (!privileged) continue;
            if (checked++ >= 15) break;
            String arn = a.getExternalId();
            if (arn == null || arn.isBlank()) continue;
            List<String> gen = new ArrayList<>(List.of("aws", "iam", "generate-service-last-accessed-details",
                    "--arn", arn, "--output", "json"));
            if (profile != null && !profile.isBlank()) {
                gen.add("--profile");
                gen.add(profile);
            }
            ProcessRunner.ProcessOutcome g = processRunner.run(gen, 45);
            if (!g.success() || g.stdout() == null) continue;
            try {
                String jobId = mapper.readTree(g.stdout()).path("JobId").asText("");
                if (jobId.isBlank()) continue;
                // brief poll
                JsonNode details = null;
                for (int i = 0; i < 4; i++) {
                    try {
                        Thread.sleep(800);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    List<String> get = new ArrayList<>(List.of("aws", "iam", "get-service-last-accessed-details",
                            "--job-id", jobId, "--output", "json"));
                    if (profile != null && !profile.isBlank()) {
                        get.add("--profile");
                        get.add(profile);
                    }
                    ProcessRunner.ProcessOutcome r = processRunner.run(get, 30);
                    if (!r.success()) continue;
                    JsonNode root = mapper.readTree(r.stdout());
                    if ("COMPLETED".equalsIgnoreCase(root.path("JobStatus").asText(""))) {
                        details = root;
                        break;
                    }
                }
                if (details == null) continue;
                int unused = 0;
                int total = 0;
                for (JsonNode s : details.path("ServicesLastAccessed")) {
                    total++;
                    if (s.path("LastAuthenticated").isMissingNode() || s.path("LastAuthenticated").isNull()
                            || s.path("LastAuthenticated").asText("").isBlank()) {
                        unused++;
                    }
                }
                if (total > 0 && unused >= Math.max(3, total / 2)) {
                    // persist unused signal on asset metadata
                    try {
                        Map<String, Object> tags = new LinkedHashMap<>();
                        tags.put("accessAdvisorUnusedServices", unused);
                        tags.put("accessAdvisorTotalServices", total);
                        a.setTagsJson(mapper.writeValueAsString(tags));
                        String m = a.getMetadataJson() == null ? "{}" : a.getMetadataJson();
                        if (!m.contains("RoleLastUsed")) {
                            // keep
                        }
                        a.setMetadataJson(m.substring(0, Math.min(m.length(), 7800))
                                + ",\"AccessAdvisorUnused\":" + unused + ",\"lastUsed\":null");
                        assetRepository.save(a);
                    } catch (Exception ignored) {
                    }
                    out.add(finding("Unused privileged services on role: " + a.getName(), Severity.HIGH, a,
                            "Access Advisor reports " + unused + "/" + total
                                    + " services never used on an admin/wildcard role.",
                            "Detach unused privileges; prefer permission boundaries + JIT.",
                            "IAM_UNUSED"));
                }
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private List<FindingDraft> awsAccessAnalyzer(String profile, String region) {
        List<FindingDraft> out = new ArrayList<>();
        List<String> cmd = new ArrayList<>(List.of("aws", "accessanalyzer", "list-findings",
                "--region", region, "--max-results", "25", "--output", "json"));
        if (profile != null && !profile.isBlank()) {
            cmd.add("--profile");
            cmd.add(profile);
        }
        ProcessRunner.ProcessOutcome r = processRunner.run(cmd, 60);
        if (!r.success() || r.stdout() == null || r.stdout().isBlank()) {
            return out;
        }
        try {
            JsonNode root = mapper.readTree(r.stdout());
            for (JsonNode f : root.path("findings")) {
                String id = f.path("id").asText(f.path("findingId").asText("aa"));
                String res = f.path("resource").asText(f.path("resourceType").asText("resource"));
                String status = f.path("status").asText("ACTIVE");
                if (!"ACTIVE".equalsIgnoreCase(status)) continue;
                out.add(new FindingDraft()
                        .setTitle("Access Analyzer: " + f.path("findingType").asText("external access") + " on " + res)
                        .setDescription(f.toString().substring(0, Math.min(f.toString().length(), 1500)))
                        .setSeverity(Severity.HIGH)
                        .setCategory(FindingCategory.MISCONFIG)
                        .setSubCategory("CIEM_ACCESS_ANALYZER")
                        .setLocation(res)
                        .setComplianceTags("CIEM|CIS|ACCESS_ANALYZER")
                        .setRemediation("Review Access Analyzer finding " + id + " and remove unintended external access.")
                        .setEngineUsed("aws-accessanalyzer")
                        .setRawTool("aws")
                        .setFingerprint("ciem|aa|" + id));
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private FindingDraft finding(String title, Severity sev, CloudAssetEntity a, String desc, String rem, String sub) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory(sub)
                .setLocation(a.getProvider() + ":" + a.getAssetType() + ":" + a.getExternalId())
                .setComplianceTags("CIEM|IDENTITY|" + sub)
                .setRemediation(rem)
                .setEngineUsed("builtin-ciem@0.1")
                .setRawTool("builtin-ciem")
                .setFingerprint("ciem|" + sub + "|" + a.getExternalId());
    }

    private List<FindingDraft> azureRoleAssignments() {
        List<FindingDraft> out = new ArrayList<>();
        ProcessRunner.ProcessOutcome r = processRunner.run(
                List.of("az", "role", "assignment", "list", "--include-inherited", "-o", "json"), 90);
        if (!r.success() || r.stdout() == null || r.stdout().isBlank()) return out;
        try {
            JsonNode arr = mapper.readTree(r.stdout());
            if (!arr.isArray()) return out;
            int n = 0;
            for (JsonNode a : arr) {
                if (n++ >= 80) break;
                String role = a.path("roleDefinitionName").asText("");
                String principal = a.path("principalName").asText(a.path("principalId").asText("principal"));
                String principalId = a.path("principalId").asText(principal);
                String scope = a.path("scope").asText("");
                String rl = role.toLowerCase(Locale.ROOT);
                boolean privileged = rl.contains("owner") || rl.contains("contributor")
                        || rl.contains("user access administrator");
                // Persist principal as inventory identity for entitlements API
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("roleDefinitionName", role);
                meta.put("principalName", principal);
                meta.put("principalId", principalId);
                meta.put("scope", scope);
                meta.put("principalType", a.path("principalType").asText(""));
                upsertIdentity("azure", "entra-principal", principalId, principal, "global",
                        scope, meta);
                if (privileged) {
                    Severity sev = rl.contains("owner") || rl.contains("user access") ? Severity.CRITICAL : Severity.HIGH;
                    out.add(new FindingDraft()
                            .setTitle("Azure privileged role: " + role + " → " + principal)
                            .setDescription("Assignment scope: " + scope)
                            .setSeverity(sev)
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory(rl.contains("owner") ? "IAM_ADMIN" : "CIEM_PRIVILEGED")
                            .setLocation(scope)
                            .setComplianceTags("CIEM|AZURE|IDENTITY")
                            .setRemediation("Remove standing Owner/Contributor; use PIM / JIT elevation.")
                            .setEngineUsed("builtin-ciem@0.3")
                            .setRawTool("az")
                            .setFingerprint("ciem|az|" + a.path("id").asText(principal + "|" + role)));
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private List<FindingDraft> gcpIamBindings(String project) {
        List<FindingDraft> out = new ArrayList<>();
        List<String> cmd = new ArrayList<>(List.of("gcloud", "projects", "get-iam-policy",
                project == null || project.isBlank() ? "$(gcloud config get-value project)" : project,
                "--format=json"));
        // Avoid shell expansion — resolve project via config if blank
        if (project == null || project.isBlank()) {
            ProcessRunner.ProcessOutcome p = processRunner.run(
                    List.of("gcloud", "config", "get-value", "project"), 20);
            project = p.success() ? p.stdout().trim() : "";
            if (project.isBlank()) return out;
            cmd = new ArrayList<>(List.of("gcloud", "projects", "get-iam-policy", project, "--format=json"));
        }
        ProcessRunner.ProcessOutcome r = processRunner.run(cmd, 90);
        if (!r.success() || r.stdout() == null || r.stdout().isBlank()) return out;
        try {
            JsonNode root = mapper.readTree(r.stdout());
            for (JsonNode b : root.path("bindings")) {
                String role = b.path("role").asText("");
                String rl = role.toLowerCase(Locale.ROOT);
                if (!(rl.contains("owner") || rl.contains("editor") || rl.contains("admin")
                        || rl.endsWith(".admin") || rl.contains("iam.securityadmin"))) {
                    continue;
                }
                for (JsonNode m : b.path("members")) {
                    String member = m.asText();
                    Map<String, Object> meta = new LinkedHashMap<>();
                    meta.put("role", role);
                    meta.put("member", member);
                    meta.put("project", project);
                    String type = member.startsWith("serviceAccount:") ? "service-account"
                            : member.startsWith("user:") ? "iam-user" : "iam-binding";
                    String ext = member.contains(":") ? member.substring(member.indexOf(':') + 1) : member;
                    upsertIdentity("gcp", type, member, ext, "global", project, meta);
                    out.add(new FindingDraft()
                            .setTitle("GCP privileged binding: " + role + " → " + member)
                            .setDescription("Project IAM binding grants elevated role.")
                            .setSeverity(rl.contains("owner") || rl.contains("securityadmin")
                                    ? Severity.CRITICAL : Severity.HIGH)
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory(rl.contains("owner") ? "IAM_ADMIN" : "CIEM_PRIVILEGED")
                            .setLocation("gcp:" + project + ":" + member)
                            .setComplianceTags("CIEM|GCP|IDENTITY")
                            .setRemediation("Replace Owner/Editor with custom least-privilege roles; enable IAM Recommender.")
                            .setEngineUsed("builtin-ciem@0.3")
                            .setRawTool("gcloud")
                            .setFingerprint("ciem|gcp|" + role + "|" + member));
                    if (out.size() >= 80) return out;
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private void upsertIdentity(String provider, String type, String externalId, String name,
                                String region, String account, Map<String, Object> meta) {
        if (externalId == null || externalId.isBlank()) return;
        try {
            CloudAssetEntity e = assetRepository.findByProviderAndExternalId(provider, externalId)
                    .orElseGet(CloudAssetEntity::new);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            e.setProvider(provider);
            e.setAssetType(type);
            e.setExternalId(externalId);
            e.setName(name == null || name.isBlank() ? externalId : name);
            e.setRegion(region);
            e.setAccountId(account);
            String json = mapper.writeValueAsString(meta);
            e.setMetadataJson(json.substring(0, Math.min(json.length(), 8000)));
            e.setLastSeenAt(java.time.Instant.now());
            assetRepository.save(e);
        } catch (Exception ignored) {
        }
    }

    private static String regionFrom(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return "us-east-1";
    }

    private static String projectFrom(String target) {
        if (target.contains(":")) return target.substring(target.indexOf(':') + 1);
        return "";
    }
}
