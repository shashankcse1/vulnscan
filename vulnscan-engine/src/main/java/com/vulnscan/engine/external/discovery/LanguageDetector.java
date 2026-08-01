package com.vulnscan.engine.discovery;

import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Stream;

@Component
public class LanguageDetector {

    public record Fingerprint(Set<String> languages, Set<String> ecosystems, Set<String> manifests, boolean monorepo) {
    }

    public Fingerprint detect(Path root) {
        Set<String> languages = new LinkedHashSet<>();
        Set<String> ecosystems = new LinkedHashSet<>();
        Set<String> manifests = new LinkedHashSet<>();
        int projectMarkers = 0;

        check(root, "pom.xml", "JAVA", "MAVEN", languages, ecosystems, manifests);
        check(root, "build.gradle", "JAVA", "GRADLE", languages, ecosystems, manifests);
        check(root, "build.gradle.kts", "KOTLIN", "GRADLE", languages, ecosystems, manifests);
        check(root, "package.json", "JAVASCRIPT", "NPM", languages, ecosystems, manifests);
        check(root, "package-lock.json", "JAVASCRIPT", "NPM", languages, ecosystems, manifests);
        check(root, "requirements.txt", "PYTHON", "PIP", languages, ecosystems, manifests);
        check(root, "pyproject.toml", "PYTHON", "PIP", languages, ecosystems, manifests);
        check(root, "go.mod", "GO", "GO_MOD", languages, ecosystems, manifests);
        check(root, "Cargo.toml", "RUST", "CARGO", languages, ecosystems, manifests);
        check(root, "composer.json", "PHP", "COMPOSER", languages, ecosystems, manifests);
        check(root, "Gemfile", "RUBY", "BUNDLER", languages, ecosystems, manifests);

        try (Stream<Path> walk = Files.walk(root, 4)) {
            for (Path p : walk.filter(Files::isRegularFile).limit(5000).toList()) {
                String name = p.getFileName().toString();
                if (name.equals("pom.xml") || name.equals("package.json") || name.equals("go.mod")) {
                    projectMarkers++;
                }
                String n = name.toLowerCase();
                if (n.endsWith(".java")) languages.add("JAVA");
                if (n.endsWith(".py")) languages.add("PYTHON");
                if (n.endsWith(".go")) languages.add("GO");
                if (n.endsWith(".js") || n.endsWith(".ts")) languages.add("JAVASCRIPT");
                if (n.endsWith(".rs")) languages.add("RUST");
            }
        } catch (Exception ignored) {
        }

        return new Fingerprint(languages, ecosystems, manifests, projectMarkers > 1);
    }

    private void check(Path root, String file, String language, String ecosystem,
                       Set<String> languages, Set<String> ecosystems, Set<String> manifests) {
        Path p = root.resolve(file);
        if (Files.exists(p)) {
            languages.add(language);
            ecosystems.add(ecosystem);
            manifests.add(file);
        }
    }
}
