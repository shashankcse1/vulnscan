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

class TargetValidatorTest {

    private TargetValidator validator;
    private SecurityProperties props;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        props = new SecurityProperties();
        props.setRequireOwnedTargetAttestation(true);
        props.setBlockPrivateTargets(true);
        props.setAllowPrivateTargets(false);
        validator = new TargetValidator(props);
    }

    @Test
    void blocksMetadataEndpoint() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "http://169.254.169.254/latest/meta-data",
                Map.of("ownedTarget", "true"));
        assertThrows(SecurityException.class, () -> validator.validate(ScanTargetType.WEB_APP, req));
    }

    @Test
    void requiresOwnedTargetForWeb() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "https://example.com", Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(ScanTargetType.WEB_APP, req));
    }

    @Test
    void allowsExistingPath(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("pom.xml");
        Files.writeString(file, "<project></project>");
        ScanRequest req = new ScanRequest(UUID.randomUUID(), dir.toString(), Map.of());
        assertDoesNotThrow(() -> validator.validate(ScanTargetType.CODE, req));
    }

    @Test
    void blocksSensitiveSystemPath() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "/etc/passwd", Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(ScanTargetType.CODE, req));
    }

    @Test
    void cloudInventoryRequiresOwnership() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "aws:us-east-1", Map.of());
        assertThrows(SecurityException.class, () -> validator.validate(ScanTargetType.CLOUD_INVENTORY, req));
    }

    @Test
    void cloudInventoryAllowsWithOwnership() {
        ScanRequest req = new ScanRequest(UUID.randomUUID(), "aws:us-east-1", Map.of("ownedTarget", "true"));
        assertDoesNotThrow(() -> validator.validate(ScanTargetType.CLOUD_INVENTORY, req));
    }

    @Test
    void mobileAndFirmwareRequireExistingPath(@TempDir Path dir) throws Exception {
        Path apk = dir.resolve("a.apk");
        Files.writeString(apk, "PK");
        assertDoesNotThrow(() -> validator.validate(ScanTargetType.MOBILE,
                new ScanRequest(UUID.randomUUID(), apk.toString(), Map.of())));
        assertDoesNotThrow(() -> validator.validate(ScanTargetType.FIRMWARE,
                new ScanRequest(UUID.randomUUID(), apk.toString(), Map.of())));
    }
}
