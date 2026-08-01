package com.vulnscan.engine.security;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.spi.FindingDraft;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretRedactorTest {

    @Test
    void redactsSecretCategoryEvidence() {
        SecurityProperties props = new SecurityProperties();
        props.setForceSecretRedaction(true);
        SecretRedactor redactor = new SecretRedactor(props);
        FindingDraft f = new FindingDraft()
                .setCategory(FindingCategory.SECRET)
                .setRawEvidence("password=SuperSecret123!")
                .setDescription("password=SuperSecret123!");
        List<FindingDraft> list = new ArrayList<>(List.of(f));
        redactor.apply(list);
        assertTrue(f.isRedacted());
        assertFalse(f.getRawEvidence().contains("SuperSecret123!"));
        assertTrue(f.getDescription().contains("REDACTED"));
    }
}
