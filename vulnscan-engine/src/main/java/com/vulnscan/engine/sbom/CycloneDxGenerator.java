package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CycloneDxGenerator {

    private final ObjectMapper mapper = new ObjectMapper();

    public String generateFromPath(Path root) throws Exception {
        Map<String, String> components = new LinkedHashMap<>();
        components.putAll(parseMaven(root));
        components.putAll(parseNpm(root));
        components.putAll(parsePip(root));
        components.putAll(parseGo(root));

        ObjectNode bom = mapper.createObjectNode();
        bom.put("bomFormat", "CycloneDX");
        bom.put("specVersion", "1.5");
        bom.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        bom.put("version", 1);
        ObjectNode metadata = bom.putObject("metadata");
        metadata.put("timestamp", Instant.now().toString());
        ArrayNode tools = metadata.putArray("tools");
        ObjectNode tool = tools.addObject();
        tool.put("vendor", "vulnscan");
        tool.put("name", "vulnscan");
        tool.put("version", "0.1.0");
        ObjectNode component = metadata.putObject("component");
        component.put("type", "application");
        component.put("name", root.getFileName() == null ? "project" : root.getFileName().toString());

        ArrayNode comps = bom.putArray("components");
        for (Map.Entry<String, String> e : components.entrySet()) {
            ObjectNode c = comps.addObject();
            c.put("type", "library");
            c.put("name", e.getKey());
            c.put("version", e.getValue());
            c.put("purl", "pkg:generic/" + e.getKey() + "@" + e.getValue());
        }
        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(bom);
    }

    public Map<String, String> extractComponents(String cycloneDxJson) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        var root = mapper.readTree(cycloneDxJson);
        if (root.has("components") && root.get("components").isArray()) {
            for (var c : root.get("components")) {
                out.put(c.path("name").asText(), c.path("version").asText());
            }
        }
        return out;
    }

    private Map<String, String> parseMaven(Path root) throws Exception {
        Map<String, String> result = new LinkedHashMap<>();
        Path pom = root.resolve("pom.xml");
        if (!Files.exists(pom)) return result;
        Matcher m = Pattern.compile(
                "<dependency>\\s*<groupId>([^<]+)</groupId>\\s*<artifactId>([^<]+)</artifactId>\\s*<version>([^<]+)</version>",
                Pattern.DOTALL).matcher(Files.readString(pom));
        while (m.find()) result.put(m.group(2).trim(), m.group(3).trim());
        return result;
    }

    private Map<String, String> parseNpm(Path root) throws Exception {
        Map<String, String> result = new LinkedHashMap<>();
        Path pkg = root.resolve("package.json");
        if (!Files.exists(pkg)) return result;
        Matcher m = Pattern.compile("\"([@A-Za-z0-9._\\-/]+)\"\\s*:\\s*\"\\^?v?([0-9]+\\.[0-9]+\\.[0-9]+[^\"]*)\"")
                .matcher(Files.readString(pkg));
        while (m.find()) {
            String name = m.group(1);
            if (!name.equals("name")) result.putIfAbsent(name, m.group(2));
        }
        return result;
    }

    private Map<String, String> parsePip(Path root) throws Exception {
        Map<String, String> result = new LinkedHashMap<>();
        Path req = root.resolve("requirements.txt");
        if (!Files.exists(req)) return result;
        for (String line : Files.readAllLines(req)) {
            String[] p = line.trim().split("==");
            if (p.length == 2) result.put(p[0].trim(), p[1].trim());
        }
        return result;
    }

    private Map<String, String> parseGo(Path root) throws Exception {
        Map<String, String> result = new LinkedHashMap<>();
        Path mod = root.resolve("go.mod");
        if (!Files.exists(mod)) return result;
        Matcher m = Pattern.compile("^\\s*([\\w./\\-]+)\\s+v([0-9][^\\s]+)$", Pattern.MULTILINE)
                .matcher(Files.readString(mod));
        while (m.find()) result.put(m.group(1), m.group(2));
        return result;
    }
}
