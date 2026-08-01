package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

class BuiltinLicenseEngineTest {

    @TempDir
    Path dir;

    @Test
    void detectsGplFromPolicy() throws Exception {
        Path policy = dir.resolve("licenses.yaml");
        Files.writeString(policy, """
                allow: [MIT]
                deny: [GPL-3.0]
                """);
        Path project = dir.resolve("proj");
        Files.createDirectories(project);
        Files.writeString(project.resolve("LICENSE"), "GNU GENERAL PUBLIC LICENSE\nVersion 3\n");

        VulnScanProperties props = new VulnScanProperties();
        props.getBuiltin().setLicensePolicy(policy.toString());
        BuiltinLicenseEngine engine = new BuiltinLicenseEngine(props);
        List<FindingDraft> findings = engine.scanPath(project);
        assertTrue(findings.stream().anyMatch(f -> f.getCategory() == FindingCategory.LICENSE));
    }

    @Test
    void packageCtorDenySetWorks() throws Exception {
        Path project = dir.resolve("p2");
        Files.createDirectories(project);
        Files.writeString(project.resolve("LICENSE"), "SSPL-1.0\n");
        BuiltinLicenseEngine engine = BuiltinLicenseEngine.withPolicy(Set.of("SSPL-1.0"), Set.of("MIT"));
        assertTrue(engine.scanPath(project).stream().anyMatch(f -> f.getCategory() == FindingCategory.LICENSE));
    }
}
