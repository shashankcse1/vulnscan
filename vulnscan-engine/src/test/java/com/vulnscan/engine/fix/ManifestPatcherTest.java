package com.vulnscan.engine.fix;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ManifestPatcherTest {

    @Test
    void bumpsMavenAndNpmFromRemediation() {
        ManifestPatcher patcher = new ManifestPatcher();
        FindingEntity maven = finding("log4j-core", "2.14.1", "Upgrade to 2.17.1");
        FindingEntity npm = finding("lodash", "4.17.19", "Upgrade lodash to 4.17.21");
        Map<String, String> files = Map.of(
                "pom.xml", """
                        <project><dependencies>
                        <dependency><groupId>org.apache.logging.log4j</groupId>
                        <artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
                        </dependencies></project>
                        """,
                "package.json", "{\"dependencies\":{\"lodash\":\"4.17.19\"}}"
        );
        List<ManifestPatcher.Patch> patches = patcher.buildPatches(List.of(maven, npm), files);
        assertEquals(2, patches.size());
        assertTrue(patches.stream().anyMatch(p -> p.content().contains("2.17.1")));
        assertTrue(patches.stream().anyMatch(p -> p.content().contains("4.17.21")));
    }

    @Test
    void skipsWhenNoFixedVersion() {
        ManifestPatcher patcher = new ManifestPatcher();
        FindingEntity f = finding("left-pad", "1.0.0", "Review manually");
        assertTrue(patcher.buildPatches(List.of(f), Map.of("package.json", "{\"dependencies\":{\"left-pad\":\"1.0.0\"}}")).isEmpty());
    }

    private FindingEntity finding(String pkg, String ver, String remediation) {
        FindingEntity f = new FindingEntity();
        f.setCategory(FindingCategory.SCA);
        f.setSeverity(Severity.HIGH);
        f.setPackageName(pkg);
        f.setPackageVersion(ver);
        f.setRemediation(remediation);
        f.setTitle(pkg);
        f.setFingerprint(pkg);
        return f;
    }
}
