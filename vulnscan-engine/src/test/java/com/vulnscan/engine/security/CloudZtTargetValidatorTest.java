package com.vulnscan.engine.security;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.spi.ScanRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CloudZtTargetValidatorTest {

    private TargetValidator validator;

    @BeforeEach
    void setUp() {
        SecurityProperties props = new SecurityProperties();
        props.setRequireOwnedTargetAttestation(true);
        validator = new TargetValidator(props);
    }

    @Test
    void liveAwsRequiresOwnedTarget() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "aws:us-east-1", Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(ScanTargetType.CLOUD_ZT, req));
    }

    @Test
    void liveAwsAllowedWithAttestation() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "aws:us-east-1",
                Map.of("ownedTarget", "true"));
        assertDoesNotThrow(() -> validator.validate(ScanTargetType.CLOUD_ZT, req));
    }

    @Test
    void iacPathAllowedWithoutCloudAttestation(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("main.tf"), "resource \"null_resource\" \"x\" {}");
        ScanRequest req = new ScanRequest(UUID.randomUUID(), dir.toString(), Map.of());
        assertDoesNotThrow(() -> validator.validate(ScanTargetType.CLOUD_ZT, req));
    }
}
