package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.stereotype.Service;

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
 * Live K8s RBAC → security graph: cluster-admin, wildcard verbs, default SA, links to EKS/AKS/GKE.
 */
@Service
public class K8sRbacInventoryService {

    private final ProcessRunner processRunner;
    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    public K8sRbacInventoryService(ProcessRunner processRunner,
                                   CloudAssetRepository assetRepository,
                                   CloudAssetEdgeRepository edgeRepository) {
        this.processRunner = processRunner;
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    public List<FindingDraft> assess(String context) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!processRunner.commandExists("kubectl")) return findings;

        JsonNode crbs = kubectlJson(context, List.of("get", "clusterrolebindings", "-o", "json"));
        JsonNode rbs = kubectlJson(context, List.of("get", "rolebindings", "-A", "-o", "json"));
        JsonNode sas = kubectlJson(context, List.of("get", "serviceaccounts", "-A", "-o", "json"));

        UUID clusterNode = upsertClusterNode(context);
        int adminBindings = 0;
        if (crbs != null) {
            for (JsonNode item : crbs.path("items")) {
                String role = item.path("roleRef").path("name").asText("");
                String name = item.path("metadata").path("name").asText(role);
                boolean admin = "cluster-admin".equals(role) || "system:masters".equals(role)
                        || role.toLowerCase(Locale.ROOT).contains("cluster-admin");
                if (!admin) continue;
                adminBindings++;
                String ext = "k8s:crb:" + name;
                UUID id = upsert("k8s", "clusterrolebinding", ext, name, "cluster", context,
                        Map.of("roleRef", role, "subjects", item.path("subjects")));
                if (clusterNode != null) link(id, clusterNode, "admin-of");
                findings.add(finding("K8s cluster-admin binding: " + name, Severity.CRITICAL,
                        "Binding grants " + role + " — full cluster control.",
                        "Remove standing cluster-admin; use break-glass groups.",
                        "K8S_CLUSTER_ADMIN", ext));
                if (adminBindings >= 25) break;
            }
        }
        if (rbs != null) {
            int wild = 0;
            for (JsonNode item : rbs.path("items")) {
                String role = item.path("roleRef").path("name").asText("");
                if (!(role.contains("*") || "admin".equalsIgnoreCase(role) || "cluster-admin".equals(role))) {
                    continue;
                }
                String ns = item.path("metadata").path("namespace").asText("default");
                String name = item.path("metadata").path("name").asText();
                String ext = "k8s:rb:" + ns + ":" + name;
                UUID id = upsert("k8s", "rolebinding", ext, ns + "/" + name, ns, context,
                        Map.of("roleRef", role, "namespace", ns));
                if (clusterNode != null) link(id, clusterNode, "assumes");
                findings.add(finding("K8s privileged RoleBinding: " + ns + "/" + name, Severity.HIGH,
                        "RoleBinding references privileged role " + role,
                        "Scope RoleBindings to least-privilege Roles.",
                        "K8S_RBAC_PRIV", ext));
                if (++wild >= 20) break;
            }
        }
        if (sas != null) {
            int defaults = 0;
            for (JsonNode item : sas.path("items")) {
                String name = item.path("metadata").path("name").asText("");
                String ns = item.path("metadata").path("namespace").asText("default");
                if (!"default".equals(name)) continue;
                boolean automount = item.path("automountServiceAccountToken").asBoolean(true);
                if (!automount) continue;
                String ext = "k8s:sa:" + ns + ":default";
                UUID id = upsert("k8s", "service-account", ext, ns + "/default", ns, context,
                        Map.of("automountServiceAccountToken", true, "namespace", ns));
                if (clusterNode != null) link(id, clusterNode, "assumes");
                findings.add(finding("Default ServiceAccount token automount: " + ns, Severity.MEDIUM,
                        "Namespace uses default SA with automountServiceAccountToken enabled.",
                        "Disable automount; create dedicated least-privilege SAs.",
                        "K8S_DEFAULT_SA", ext));
                if (++defaults >= 15) break;
            }
        }

        findings.addAll(assessNetworkPolicies(context, clusterNode));
        findings.addAll(assessPodImages(context, clusterNode));

        // Link cluster node to EKS/AKS/GKE inventory assets
        if (clusterNode != null) {
            for (CloudAssetEntity a : assetRepository.findAll()) {
                if (!isCloudCluster(a.getAssetType())) continue;
                link(clusterNode, a.getId(), "runs-on");
            }
        }
        return findings;
    }

    private List<FindingDraft> assessNetworkPolicies(String context, UUID clusterNode) {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode netpols = kubectlJson(context, List.of("get", "networkpolicies", "-A", "-o", "json"));
        JsonNode ingresses = kubectlJson(context, List.of("get", "ingress", "-A", "-o", "json"));
        Set<String> nsWithNetPol = new LinkedHashSet<>();
        if (netpols != null) {
            for (JsonNode item : netpols.path("items")) {
                String ns = item.path("metadata").path("namespace").asText("default");
                String name = item.path("metadata").path("name").asText();
                nsWithNetPol.add(ns);
                String ext = "k8s:netpol:" + ns + ":" + name;
                UUID id = upsert("k8s", "networkpolicy", ext, ns + "/" + name, ns, context,
                        Map.of("namespace", ns, "policy", name));
                if (clusterNode != null) link(id, clusterNode, "isolates");
            }
        }
        Set<String> ingressNs = new LinkedHashSet<>();
        if (ingresses != null) {
            for (JsonNode item : ingresses.path("items")) {
                String ns = item.path("metadata").path("namespace").asText("default");
                ingressNs.add(ns);
                boolean pub = item.path("status").path("loadBalancer").path("ingress").isArray()
                        && item.path("status").path("loadBalancer").path("ingress").size() > 0;
                String name = item.path("metadata").path("name").asText();
                String ext = "k8s:ingress:" + ns + ":" + name;
                UUID id = upsert("k8s", "ingress", ext, ns + "/" + name, ns, context,
                        Map.of("namespace", ns, "public", pub));
                if (clusterNode != null) link(id, clusterNode, "runs-on");
                if (pub) {
                    CloudAssetEntity e = assetRepository.findByProviderAndExternalId("k8s", ext).orElse(null);
                    if (e != null) {
                        e.setPublicExposure(true);
                        assetRepository.save(e);
                    }
                }
            }
        }
        int lateral = 0;
        for (String ns : ingressNs) {
            if (nsWithNetPol.contains(ns)) continue;
            if ("kube-system".equals(ns) || "kube-public".equals(ns)) continue;
            String ext = "k8s:ns:" + ns + ":no-netpol";
            UUID id = upsert("k8s", "namespace", ext, ns, ns, context,
                    Map.of("networkPolicy", false, "hasIngress", true));
            if (clusterNode != null) link(id, clusterNode, "runs-on");
            findings.add(finding("Ingress namespace without NetworkPolicy: " + ns, Severity.HIGH,
                    "Namespace exposes Ingress but has no NetworkPolicy — lateral movement risk.",
                    "Add default-deny NetworkPolicy and allow only required flows.",
                    "K8S_LATERAL_NO_NETPOL", ext));
            if (++lateral >= 20) break;
        }
        return findings;
    }

    private List<FindingDraft> assessPodImages(String context, UUID clusterNode) {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode pods = kubectlJson(context, List.of("get", "pods", "-A", "-o", "json"));
        if (pods == null) return findings;
        int n = 0;
        for (JsonNode item : pods.path("items")) {
            if (n >= 40) break;
            String ns = item.path("metadata").path("namespace").asText("default");
            String pod = item.path("metadata").path("name").asText();
            for (JsonNode c : item.path("status").path("containerStatuses")) {
                String imageId = c.path("imageID").asText(c.path("image").asText(""));
                String digest = extractDigest(imageId);
                if (digest.isBlank()) digest = extractDigest(c.path("image").asText(""));
                if (digest.isBlank()) continue;
                String ext = "k8s:image:" + digest;
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("imageDigest", digest);
                meta.put("image", c.path("image").asText(""));
                meta.put("imageID", imageId);
                meta.put("pod", ns + "/" + pod);
                UUID img = upsert("k8s", "container-image", ext, digest, "cluster", context, meta);
                if (clusterNode != null) link(img, clusterNode, "runs-on");
                // also mirror digest onto a workload node for code-to-cloud
                String wExt = "k8s:workload:" + ns + ":" + pod;
                UUID w = upsert("k8s", "workload", wExt, ns + "/" + pod, ns, context, meta);
                if (clusterNode != null) link(w, clusterNode, "runs-on");
                link(w, img, "uses-image");
                n++;
                if (n >= 40) break;
            }
        }
        if (n > 0) {
            findings.add(new FindingDraft()
                    .setTitle("K8s workload image digests indexed: " + n)
                    .setDescription("Container image digests from live pods linked for code-to-cloud lineage.")
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setSubCategory("K8S_IMAGE_DIGEST")
                    .setComplianceTags("K8S|SBOM|LINEAGE")
                    .setEngineUsed("builtin-k8s-rbac@0.2")
                    .setRawTool("kubectl")
                    .setFingerprint("k8s|images|" + context + "|" + n));
        }
        return findings;
    }

    private static String extractDigest(String image) {
        if (image == null || image.isBlank()) return "";
        int at = image.toLowerCase(Locale.ROOT).indexOf("@sha256:");
        if (at >= 0) return image.substring(at + 1).toLowerCase(Locale.ROOT);
        int sha = image.toLowerCase(Locale.ROOT).indexOf("sha256:");
        if (sha >= 0) {
            String rest = image.substring(sha);
            int end = rest.indexOf(' ');
            return (end > 0 ? rest.substring(0, end) : rest).toLowerCase(Locale.ROOT);
        }
        return "";
    }

    private UUID upsertClusterNode(String context) {
        String name = context == null || context.isBlank() || "current".equals(context) ? "current-cluster" : context;
        return upsert("k8s", "cluster", "k8s:cluster:" + name, name, "cluster", context, Map.of("context", name));
    }

    private UUID upsert(String provider, String type, String externalId, String name,
                        String region, String account, Map<String, Object> meta) {
        try {
            CloudAssetEntity e = assetRepository.findByProviderAndExternalId(provider, externalId)
                    .orElseGet(CloudAssetEntity::new);
            if (e.getId() == null) e.setId(UUID.randomUUID());
            e.setProvider(provider);
            e.setAssetType(type);
            e.setExternalId(externalId);
            e.setName(name);
            e.setRegion(region);
            e.setAccountId(account);
            String json = mapper.writeValueAsString(meta);
            e.setMetadataJson(json.substring(0, Math.min(json.length(), 4000)));
            e.setLastSeenAt(Instant.now());
            return assetRepository.save(e).getId();
        } catch (Exception ex) {
            return null;
        }
    }

    private void link(UUID from, UUID to, String relation) {
        if (from == null || to == null || from.equals(to)) return;
        if (edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, relation)) return;
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(from);
        edge.setToAssetId(to);
        edge.setRelation(relation);
        edgeRepository.save(edge);
    }

    private JsonNode kubectlJson(String context, List<String> args) {
        List<String> cmd = new ArrayList<>();
        cmd.add("kubectl");
        if (context != null && !context.isBlank() && !"current".equals(context)) {
            cmd.add("--context");
            cmd.add(context);
        }
        cmd.addAll(args);
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success() || out.stdout() == null || out.stdout().isBlank()) return null;
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private FindingDraft finding(String title, Severity sev, String desc, String rem, String sub, String loc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory(sub)
                .setLocation(loc)
                .setComplianceTags("K8S|RBAC|CIS-5|" + sub)
                .setRemediation(rem)
                .setEngineUsed("builtin-k8s-rbac@0.1")
                .setRawTool("kubectl")
                .setFingerprint("k8s|rbac|" + sub + "|" + loc);
    }

    private static boolean isCloudCluster(String type) {
        if (type == null) return false;
        String t = type.toLowerCase(Locale.ROOT);
        return t.equals("eks") || t.equals("aks") || t.equals("gke")
                || t.contains("eks") || t.contains("aks") || t.contains("gke");
    }
}
