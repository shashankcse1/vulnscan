package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BuiltinScaEngineTest {

    private final BuiltinScaEngine engine = new BuiltinScaEngine();

    @Test
    void flagsNearMissBrandjackPackageName(@TempDir Path dir) throws Exception {
        // "reactt" is a single-character insertion away from "react" — the brandjack heuristic
        // (near-miss spelling / decoy affix around a small set of popular brands) should flag it,
        // while an exact match to the real brand name must never be flagged.
        Files.writeString(dir.resolve("package.json"), """
                {
                  "name": "demo",
                  "dependencies": {
                    "reactt": "1.0.0",
                    "react": "18.2.0"
                  }
                }
                """);

        List<FindingDraft> findings = engine.scanPath(dir);

        FindingDraft brandjack = findings.stream()
                .filter(f -> f.getPackageName() != null && f.getPackageName().equals("reactt"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("expected a brandjack finding for 'reactt'"));
        assertTrue(brandjack.getTitle().toLowerCase().contains("brandjack"));
        assertEquals(FindingCategory.MALICIOUS_PACKAGE, brandjack.getCategory());
        assertTrue(brandjack.getFingerprint().startsWith("malware|brandjack|"));

        assertFalse(findings.stream().anyMatch(f -> "react".equals(f.getPackageName())),
                "exact match to the real brand name must never be flagged as brandjack");
    }

    @Test
    void flagsDecoyAffixBrandjackPackageNames(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("package.json"), """
                {
                  "name": "demo",
                  "dependencies": {
                    "lodash-js": "1.0.0",
                    "node-express": "1.0.0"
                  }
                }
                """);

        List<FindingDraft> findings = engine.scanPath(dir);

        assertTrue(findings.stream().anyMatch(f -> "lodash-js".equals(f.getPackageName())
                && f.getTitle().toLowerCase().contains("brandjack")));
        assertTrue(findings.stream().anyMatch(f -> "node-express".equals(f.getPackageName())
                && f.getTitle().toLowerCase().contains("brandjack")));
    }

    @Test
    void doesNotFlagUnrelatedPackageNames(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("package.json"), """
                {
                  "name": "demo",
                  "dependencies": {
                    "left-pad": "1.0.0"
                  }
                }
                """);

        List<FindingDraft> findings = engine.scanPath(dir);

        assertFalse(findings.stream().anyMatch(f -> "left-pad".equals(f.getPackageName())
                && f.getTitle() != null && f.getTitle().toLowerCase().contains("brandjack")));
    }
}
