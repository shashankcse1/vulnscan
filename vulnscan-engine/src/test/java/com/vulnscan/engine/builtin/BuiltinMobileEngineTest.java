package com.vulnscan.engine.builtin;

import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class BuiltinMobileEngineTest {

    @TempDir
    Path dir;

    @Test
    void detectsSecretInApk() throws Exception {
        Path apk = dir.resolve("app.apk");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            zos.putNextEntry(new ZipEntry("assets/config.json"));
            zos.write("{\"apiKey\":\"AKIAIOSFODNN7EXAMPLE\"}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        List<FindingDraft> findings = new BuiltinMobileEngine(mock(ProcessRunner.class)).scan(apk);
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle() != null && f.getTitle().toLowerCase().contains("secret")));
    }

    @Test
    void detectsWebViewBridgeInDexStrings() throws Exception {
        Path apk = dir.resolve("webview.apk");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            zos.putNextEntry(new ZipEntry("classes.dex"));
            zos.write("padding addJavascriptInterface(bridge) setJavaScriptEnabled(true)".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            // binary-ish with permission strings
            zos.write(("xxxxandroid.permission.CAMERA\0android.permission.READ_SMS\0usesCleartextTraffic\0")
                    .getBytes(StandardCharsets.ISO_8859_1));
            zos.closeEntry();
        }
        List<FindingDraft> findings = new BuiltinMobileEngine(mock(ProcessRunner.class)).scan(apk);
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle() != null && f.getTitle().toLowerCase().contains("javascriptinterface")));
        assertTrue(findings.stream().anyMatch(f ->
                f.getTitle() != null && f.getTitle().toLowerCase().contains("permission")));
    }
}
