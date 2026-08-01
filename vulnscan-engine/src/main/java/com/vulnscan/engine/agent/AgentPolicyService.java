package com.vulnscan.engine.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.engine.config.VulnScanProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Loads AI/agent coverage policy packs (see {@code policies/agents/*.yaml}) — first from the
 * configured filesystem directory ({@code vulnscan.agents.policy-dir}), falling back to the
 * bundled classpath resources so it also works from a packaged jar.
 */
@Service
public class AgentPolicyService {

    private static final Logger log = LoggerFactory.getLogger(AgentPolicyService.class);

    private final VulnScanProperties properties;
    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());

    public AgentPolicyService(VulnScanProperties properties) {
        this.properties = properties;
    }

    public String policyDir() {
        return properties.getAgents().getPolicyDir();
    }

    public String defaultPack() {
        return properties.getAgents().getDefaultPack();
    }

    /** Map summaries suitable for {@code GET /api/v1/policies/agents}. */
    public List<Map<String, Object>> listPacks() {
        Map<String, Map<String, Object>> byName = new LinkedHashMap<>();

        Path dir = Path.of(policyDir());
        if (Files.isDirectory(dir)) {
            try (var stream = Files.list(dir)) {
                for (Path file : stream.filter(Files::isRegularFile)
                        .filter(p -> {
                            String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                            return n.endsWith(".yaml") || n.endsWith(".yml");
                        }).toList()) {
                    try {
                        AgentCoveragePolicy pack = parse(Files.readString(file), file.toString());
                        byName.put(pack.name(), summaryOf(pack, "file:" + file));
                    } catch (Exception e) {
                        log.warn("Failed to parse agent policy pack {}: {}", file, e.getMessage());
                    }
                }
            } catch (Exception e) {
                log.warn("Failed to list agent policy packs in {}: {}", dir, e.getMessage());
            }
        }

        try {
            PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
            Resource[] resources = resolver.getResources("classpath:policies/agents/*.yaml");
            for (Resource r : resources) {
                try (InputStream in = r.getInputStream()) {
                    AgentCoveragePolicy pack = parse(new String(in.readAllBytes()), "classpath:" + r.getFilename());
                    byName.putIfAbsent(pack.name(), summaryOf(pack, "classpath:" + r.getFilename()));
                } catch (Exception e) {
                    log.warn("Failed to parse classpath agent policy pack {}: {}", r.getFilename(), e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("Failed to scan classpath agent policy packs: {}", e.getMessage());
        }

        return new ArrayList<>(byName.values());
    }

    /** Load a named pack, trying the filesystem policy dir first, then bundled classpath packs. */
    public Optional<AgentCoveragePolicy> loadPack(String name) {
        if (name == null || name.isBlank()) return Optional.empty();
        String trimmed = name.trim();

        Path dir = Path.of(policyDir());
        for (String ext : new String[]{".yaml", ".yml"}) {
            Path candidate = dir.resolve(trimmed + ext);
            if (Files.isRegularFile(candidate)) {
                try {
                    return Optional.of(parse(Files.readString(candidate), candidate.toString()));
                } catch (Exception e) {
                    log.warn("Failed to load agent policy pack {}: {}", candidate, e.getMessage());
                }
            }
        }
        if (Files.isDirectory(dir)) {
            try (var stream = Files.list(dir)) {
                for (Path file : stream.filter(Files::isRegularFile).toList()) {
                    try {
                        AgentCoveragePolicy pack = parse(Files.readString(file), file.toString());
                        if (trimmed.equalsIgnoreCase(pack.name())) {
                            return Optional.of(pack);
                        }
                    } catch (Exception ignored) {
                        // non-policy or malformed file in the directory; skip
                    }
                }
            } catch (Exception e) {
                log.warn("Failed to search agent policy dir {}: {}", dir, e.getMessage());
            }
        }

        try {
            PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
            for (Resource r : resolver.getResources("classpath:policies/agents/*.yaml")) {
                try (InputStream in = r.getInputStream()) {
                    AgentCoveragePolicy pack = parse(new String(in.readAllBytes()), "classpath:" + r.getFilename());
                    if (trimmed.equalsIgnoreCase(pack.name())) {
                        return Optional.of(pack);
                    }
                } catch (Exception e) {
                    log.warn("Failed to parse classpath agent policy pack {}: {}", r.getFilename(), e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("Failed to scan classpath agent policy packs for {}: {}", trimmed, e.getMessage());
        }
        return Optional.empty();
    }

    /** Map summary for a single pack, for API responses. */
    public Map<String, Object> summary(String name) {
        return loadPack(name)
                .map(p -> summaryOf(p, "loaded"))
                .orElseGet(() -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("name", name);
                    m.put("found", false);
                    return m;
                });
    }

    private Map<String, Object> summaryOf(AgentCoveragePolicy pack, String source) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", pack.name());
        m.put("description", pack.description());
        m.put("source", source);
        m.put("found", true);
        m.put("agentCount", pack.agents().size());
        m.put("requiredAgents", pack.agents().stream()
                .filter(AgentRequirement::required)
                .map(AgentRequirement::id)
                .toList());
        m.put("agents", pack.agents().stream().map(a -> {
            Map<String, Object> am = new LinkedHashMap<>();
            am.put("id", a.id());
            am.put("displayName", a.displayName());
            am.put("required", a.required());
            am.put("minVersion", a.minVersion());
            am.put("severityIfMissing", a.severityIfMissing());
            return am;
        }).toList());
        m.put("aiAgentCount", pack.aiAgents().size());
        m.put("aiAgents", pack.aiAgents().stream().map(a -> {
            Map<String, Object> am = new LinkedHashMap<>();
            am.put("id", a.id());
            am.put("ruleCount", a.rules().size());
            return am;
        }).toList());
        return m;
    }

    private AgentCoveragePolicy parse(String content, String source) throws Exception {
        JsonNode root = yaml.readTree(content);
        if (root == null || root.isMissingNode()) {
            throw new IllegalArgumentException("Empty agent policy pack: " + source);
        }
        String name = root.path("metadata").path("name").asText("");
        if (name.isBlank()) {
            // fall back to filename stem when metadata.name is absent
            String base = source.substring(Math.max(source.lastIndexOf('/'), source.lastIndexOf('\\')) + 1);
            name = base.replaceAll("\\.ya?ml$", "");
        }
        String description = root.path("metadata").path("description").asText("");

        List<AgentRequirement> agents = new ArrayList<>();
        for (JsonNode a : root.path("spec").path("agents")) {
            List<String> namespaces = new ArrayList<>();
            a.path("requiredInNamespaces").forEach(n -> namespaces.add(n.asText()));
            agents.add(new AgentRequirement(
                    a.path("id").asText(""),
                    a.path("displayName").asText(a.path("id").asText("")),
                    a.path("scope").asText("CLUSTER"),
                    a.path("required").asBoolean(false),
                    a.path("minVersion").asText(""),
                    a.path("severityIfMissing").asText("HIGH"),
                    a.path("match").path("labelSelector").asText(""),
                    namespaces
            ));
        }

        List<AiAgentRequirement> aiAgents = new ArrayList<>();
        for (JsonNode a : root.path("spec").path("aiAgents")) {
            List<AiAgentRule> rules = new ArrayList<>();
            for (JsonNode r : a.path("rules")) {
                rules.add(new AiAgentRule(r.path("id").asText(""), r.path("severity").asText("MEDIUM")));
            }
            aiAgents.add(new AiAgentRequirement(
                    a.path("id").asText(""),
                    a.path("match").path("labelSelector").asText("ai.vulnscan.io/agent=true"),
                    rules
            ));
        }

        return new AgentCoveragePolicy(name, description, agents, aiAgents);
    }

    public record AgentRequirement(String id, String displayName, String scope, boolean required,
                                    String minVersion, String severityIfMissing, String labelSelector,
                                    List<String> requiredInNamespaces) {
    }

    public record AiAgentRule(String id, String severity) {
    }

    public record AiAgentRequirement(String id, String labelSelector, List<AiAgentRule> rules) {
    }

    public record AgentCoveragePolicy(String name, String description, List<AgentRequirement> agents,
                                       List<AiAgentRequirement> aiAgents) {
    }
}
