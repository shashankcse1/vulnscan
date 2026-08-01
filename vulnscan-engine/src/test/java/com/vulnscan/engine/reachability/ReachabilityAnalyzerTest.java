package com.vulnscan.engine.reachability;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReachabilityAnalyzerTest {

    @TempDir
    Path dir;

    @Test
    void marksImportedPackageReachable() throws Exception {
        Files.writeString(dir.resolve("App.java"), "import org.apache.log4j.Logger;\nclass App {}\n");
        List<FindingDraft> findings = new ArrayList<>();
        findings.add(sca("log4j", Severity.MEDIUM));
        List<FindingDraft> extra = new ReachabilityAnalyzer().analyze(dir, findings);
        assertTrue(findings.get(0).getComplianceTags().contains("REACHABLE"));
        assertEquals(Severity.HIGH, findings.get(0).getSeverity());
        assertTrue(extra.isEmpty());
    }

    @Test
    void unusedDependencyEmitsUnknownNotReachable() throws Exception {
        Files.writeString(dir.resolve("App.java"), "class App { void x() {} }\n");
        List<FindingDraft> findings = new ArrayList<>();
        findings.add(sca("commons-collections", Severity.HIGH));
        List<FindingDraft> extra = new ReachabilityAnalyzer().analyze(dir, findings);
        assertFalse(tagsContain(findings.get(0), "REACHABLE"));
        assertEquals(Severity.HIGH, findings.get(0).getSeverity());
        assertTrue(extra.stream().anyMatch(f -> "REACHABILITY_UNKNOWN".equals(f.getSubCategory())));
    }

    @Test
    void barePackageNameInCommentIsNotReachable() throws Exception {
        Files.writeString(dir.resolve("App.java"),
                "// mentions log4j and org.apache.logging.log4j in a comment only\nclass App {}\n");
        List<FindingDraft> findings = new ArrayList<>();
        findings.add(sca("org.apache.logging.log4j:log4j-core", Severity.MEDIUM));
        new ReachabilityAnalyzer().analyze(dir, findings);
        assertFalse(tagsContain(findings.get(0), "REACHABLE"));
        assertEquals(Severity.MEDIUM, findings.get(0).getSeverity());
    }

    private static FindingDraft sca(String pkg, Severity sev) {
        return new FindingDraft()
                .setCategory(FindingCategory.SCA)
                .setSeverity(sev)
                .setPackageName(pkg)
                .setPackageVersion("1.0.0")
                .setTitle("CVE in " + pkg);
    }

    private static boolean tagsContain(FindingDraft f, String tag) {
        return f.getComplianceTags() != null && f.getComplianceTags().contains(tag);
    }
}
