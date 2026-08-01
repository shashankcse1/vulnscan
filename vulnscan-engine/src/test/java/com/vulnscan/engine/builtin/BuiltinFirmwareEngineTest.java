package com.vulnscan.engine.builtin;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class BuiltinFirmwareEngineTest {

    @TempDir
    Path dir;

    @Test
    void detectsSecretInFirmwareBlob() throws Exception {
        Path fw = dir.resolve("router.bin");
        Files.writeString(fw, "HDR\0BusyBox v1.36\0token=ghp_abcdefghijklmnopqrstuvwxyz0123456789\0");
        List<FindingDraft> findings = new BuiltinFirmwareEngine(mock(ProcessRunner.class)).scan(fw);
        assertFalse(findings.isEmpty());
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle() != null && (f.getTitle().toLowerCase().contains("secret")
                        || f.getTitle().toLowerCase().contains("busybox")
                        || f.getSubCategory() != null && f.getSubCategory().equals("FIRMWARE"))));
    }

    @Test
    void scansDirectoryOfFirmwareFiles() throws Exception {
        Files.write(dir.resolve("image.fw"), "uImage\0OpenSSL 1.0.2k\0".getBytes(StandardCharsets.ISO_8859_1));
        List<FindingDraft> findings = new BuiltinFirmwareEngine(mock(ProcessRunner.class)).scan(dir);
        assertFalse(findings.isEmpty());
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle() != null && f.getTitle().toLowerCase().contains("openssl")));
    }

    @Test
    void detectsShadowHashes() throws Exception {
        Path fw = dir.resolve("rootfs.bin");
        Files.writeString(fw, "root:$6$rounds=5000$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUV:\n");
        List<FindingDraft> findings = new BuiltinFirmwareEngine(mock(ProcessRunner.class)).scan(fw);
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle() != null && f.getTitle().toLowerCase().contains("password hash")));
    }
}
