package com.vulnscan.engine.external;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Optional SpotBugs enricher for compiled Java classes under target/classes or build/classes.
 */
@Component
public class SpotBugsRunner {

    private static final Pattern BUG = Pattern.compile(
            "<BugInstance\\s+[^>]*type=\"([^\"]+)\"[^>]*priority=\"(\\d)\"[^>]*>(.*?)</BugInstance>",
            Pattern.DOTALL);
    private static final Pattern CLASS = Pattern.compile("<Class\\s+[^>]*classname=\"([^\"]+)\"");
    private static final Pattern SOURCE = Pattern.compile(
            "<SourceLine\\s+[^>]*sourcepath=\"([^\"]+)\"[^>]*start=\"(\\d+)\"");

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;

    public SpotBugsRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getSpotbugsPath());
    }

    public List<FindingDraft> scan(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        Path classes = findClassesDir(root);
        if (classes == null) return findings;
        String tool = properties.getTools().getSpotbugsPath();
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                tool, "-textui", "-xml:withMessages", "-effort:max", classes.toAbsolutePath().toString()
        ), 300);
        String xml = out.stdout() == null ? "" : out.stdout();
        if (xml.isBlank() && out.stderr() != null) xml = out.stderr();
        Matcher m = BUG.matcher(xml);
        while (m.find()) {
            String type = m.group(1);
            int priority = Integer.parseInt(m.group(2));
            String body = m.group(3);
            String cls = first(CLASS, body, type);
            String loc = first(SOURCE, body, cls);
            Matcher sm = SOURCE.matcher(body);
            if (sm.find()) {
                loc = sm.group(1) + ":" + sm.group(2);
            }
            findings.add(new FindingDraft()
                    .setTitle("SpotBugs: " + type)
                    .setDescription("SpotBugs reported " + type + " in " + cls)
                    .setSeverity(priority <= 1 ? Severity.HIGH : (priority == 2 ? Severity.MEDIUM : Severity.LOW))
                    .setCategory(FindingCategory.SAST)
                    .setSubCategory(type)
                    .setLanguage("JAVA")
                    .setLocation(loc)
                    .setRemediation("Review SpotBugs pattern " + type + " and apply the recommended fix.")
                    .setEngineUsed("spotbugs")
                    .setRawTool("spotbugs")
                    .setFingerprint("spotbugs|" + type + "|" + loc));
        }
        return findings;
    }

    private Path findClassesDir(Path root) {
        for (String rel : List.of("target/classes", "build/classes/java/main", "build/classes")) {
            Path p = root.resolve(rel);
            if (Files.isDirectory(p)) return p;
        }
        try (Stream<Path> walk = Files.walk(root, 4)) {
            return walk.filter(Files::isDirectory)
                    .filter(p -> p.getFileName().toString().equals("classes"))
                    .filter(p -> p.toString().contains("target") || p.toString().contains("build"))
                    .findFirst().orElse(null);
        } catch (Exception e) {
            return null;
        }
    }

    private String first(Pattern p, String body, String fallback) {
        Matcher m = p.matcher(body);
        return m.find() ? m.group(1) : fallback;
    }
}
