package com.vulnscan.engine.correlate;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class CorrelationRuleLoader {

    private static final Logger log = LoggerFactory.getLogger(CorrelationRuleLoader.class);

    public record Rule(String id, String title, String description, List<String> allOf, List<String> anyOf) {}

    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());
    private volatile List<Rule> cached;

    public List<Rule> rules() {
        if (cached != null) return cached;
        synchronized (this) {
            if (cached != null) return cached;
            List<Rule> out = new ArrayList<>();
            try {
                PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
                Resource[] resources = resolver.getResources("classpath:correlate/*.yaml");
                for (Resource r : resources) {
                    try (InputStream in = r.getInputStream()) {
                        JsonNode root = yaml.readTree(in);
                        for (JsonNode n : root.path("rules")) {
                            List<String> allOf = new ArrayList<>();
                            List<String> anyOf = new ArrayList<>();
                            n.path("allOf").forEach(x -> allOf.add(x.asText()));
                            n.path("anyOf").forEach(x -> anyOf.add(x.asText()));
                            out.add(new Rule(
                                    n.path("id").asText(),
                                    n.path("title").asText(),
                                    n.path("description").asText(""),
                                    allOf,
                                    anyOf));
                        }
                    }
                }
            } catch (Exception e) {
                // keep empty; CorrelationEngine falls back to builtin rules when none load
                log.warn("Failed to load correlation rules from classpath:correlate/*.yaml: {}", e.getMessage(), e);
            }
            cached = List.copyOf(out);
            return cached;
        }
    }

    public boolean matches(Rule rule, Map<String, Boolean> flags) {
        for (String f : rule.allOf()) {
            if (!Boolean.TRUE.equals(flags.get(f))) return false;
        }
        if (rule.anyOf().isEmpty()) return !rule.allOf().isEmpty();
        for (String f : rule.anyOf()) {
            if (Boolean.TRUE.equals(flags.get(f))) return true;
        }
        return false;
    }
}
