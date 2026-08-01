package com.vulnscan.engine.fix;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiCodePatcherTest {

    @Test
    void heuristicReplacesWeakHash() {
        FindingEntity f = new FindingEntity();
        f.setCategory(FindingCategory.SAST);
        f.setSeverity(Severity.HIGH);
        f.setTitle("Weak cryptography MD5");
        f.setLocation("Crypto.java:10");
        f.setFingerprint("x");
        String src = "MessageDigest.getInstance(\"MD5\");\n";
        List<ManifestPatcher.Patch> patches = new AiCodePatcher().buildPatches(List.of(f), Map.of("Crypto.java", src));
        assertFalse(patches.isEmpty());
        assertTrue(patches.get(0).content().contains("SHA-256"));
    }
}
