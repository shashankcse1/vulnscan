package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.policy.RulePackService;
import org.junit.jupiter.api.Test;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BuiltinSecretsEngineTest {

    @TempDir
    Path dir;

    @Test
    void detectsAndRedactsAwsKey() throws Exception {
        Files.writeString(dir.resolve("config.env"), "AWS_KEY=AKIAIOSFODNN7EXAMPLE\n");
        BuiltinSecretsEngine engine = new BuiltinSecretsEngine(mock(RulePackService.class));
        List<FindingDraft> findings = engine.scanPath(dir);
        assertTrue(findings.stream().anyMatch(f -> f.getCategory() == FindingCategory.SECRET));
        assertTrue(findings.stream()
                .filter(f -> f.getCategory() == FindingCategory.SECRET)
                .allMatch(FindingDraft::isRedacted));
        assertTrue(findings.stream()
                .filter(f -> f.getCategory() == FindingCategory.SECRET)
                .noneMatch(f -> f.getRawEvidence() != null && f.getRawEvidence().contains("AKIAIOSFODNN7EXAMPLE")));
    }

    @Test
    void detectsSecretPrintedInJava() throws Exception {
        Path src = dir.resolve("Main.java");
        Files.writeString(src, """
                public class Main {
                  public static void main(String[] args) {
                    String password = "SuperSecret123!";
                    System.out.println(password);
                  }
                }
                """);
        BuiltinSecretsEngine engine = new BuiltinSecretsEngine(mock(RulePackService.class));
        List<FindingDraft> findings = engine.scanPath(dir);
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.SECRET
                        && "PRINTED_OR_LOGGED".equals(f.getSubCategory())
                        && f.getSeverity() == Severity.CRITICAL),
                "expected printed/logged secret finding");
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.SECRET
                        && "HARDCODED".equals(f.getSubCategory())),
                "expected hardcoded password assignment");
    }

    @Test
    void detectsSecretLoggedInJavascript() throws Exception {
        Files.writeString(dir.resolve("app.js"), """
                const apiKey = "sk_live_abcdefghijklmnopqrstuv";
                console.log("using key", apiKey);
                """);
        BuiltinSecretsEngine engine = new BuiltinSecretsEngine(mock(RulePackService.class));
        List<FindingDraft> findings = engine.scanPath(dir);
        assertTrue(findings.stream().anyMatch(f ->
                "PRINTED_OR_LOGGED".equals(f.getSubCategory())));
    }

    @Test
    void detectsSecretLoggedInPython() throws Exception {
        Files.writeString(dir.resolve("app.py"), """
                token = "ghp_abcdefghijklmnopqrstuvwxyz12"
                logging.info("token=%s", token)
                """);
        BuiltinSecretsEngine engine = new BuiltinSecretsEngine(mock(RulePackService.class));
        List<FindingDraft> findings = engine.scanPath(dir);
        assertTrue(findings.stream().anyMatch(f ->
                f.getCategory() == FindingCategory.SECRET
                        && ("PRINTED_OR_LOGGED".equals(f.getSubCategory())
                        || f.getTitle().contains("GitHub"))));
    }
}
