package com.vulnscan.engine.policy;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class QualityGatePolicyLoaderTest {

    private final QualityGatePolicyLoader loader = new QualityGatePolicyLoader();

    @Test
    void loadsReleaseAndStrictFromClasspath() {
        var release = loader.loadByName("release");
        assertEquals("release", release.name());
        assertEquals(Severity.CRITICAL, release.options().failAtOrAbove());
        assertTrue(release.options().failCategories().contains(FindingCategory.SECRET));

        var strict = loader.loadByName("strict");
        assertEquals(Severity.HIGH, strict.options().failAtOrAbove());
        assertTrue(strict.options().blockUnsignedImages());
        assertTrue(loader.listBundled().size() >= 2);
    }
}
