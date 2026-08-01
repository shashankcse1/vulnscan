package com.vulnscan.engine.builtin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Firmware image analysis: magic bytes, embedded secrets, BusyBox/OpenSSL CVE heuristics,
 * ELF/shadow inspection, optional binwalk/trivy CVE ingestion.
 */
@Component
public class BuiltinFirmwareEngine {

    private static final Pattern BUSYBOX = Pattern.compile("BusyBox v(\\d+)\\.(\\d+)(?:\\.(\\d+))?", Pattern.CASE_INSENSITIVE);
    private static final Pattern OPENSSL = Pattern.compile("OpenSSL\\s+(\\d+)\\.(\\d+)\\.(\\d+)([a-z]?)", Pattern.CASE_INSENSITIVE);
    private static final Pattern SHADOW_HASH = Pattern.compile("(?m)^[^:]+:\\$([156y])\\$[^\n]{20,}");

    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public BuiltinFirmwareEngine(ProcessRunner processRunner) {
        this.processRunner = processRunner;
    }

    public List<FindingDraft> scan(Path target) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(target)) {
            findings.add(info("Firmware target missing", target.toString()));
            return findings;
        }
        Path root = Files.isDirectory(target) ? target : target.getParent() == null ? target : target.getParent();
        if (Files.isRegularFile(target)) {
            findings.addAll(scanBlob(target));
        }
        try (Stream<Path> walk = Files.walk(root, 5)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> isFirmwareLike(p) || isInterestingFs(p))
                    .limit(400)
                    .forEach(p -> findings.addAll(scanBlob(p)));
        } catch (IOException e) {
            findings.add(info("Firmware walk incomplete", e.getMessage()));
        }
        if (processRunner.commandExists("binwalk") && Files.isRegularFile(target)) {
            ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                    "binwalk", "-y", "filesystem", target.toAbsolutePath().toString()
            ), 120);
            if (out.stdout() != null) {
                String s = out.stdout().toLowerCase(Locale.ROOT);
                if (s.contains("squashfs")) {
                    findings.add(finding("SquashFS filesystem detected in firmware", Severity.MEDIUM,
                            target.toString(), "Binwalk reported SquashFS — extract and SCA the rootfs.",
                            "Extract rootfs and run CODE/CONTAINER scans on the filesystem."));
                }
                if (s.contains("jffs2") || s.contains("ubifs") || s.contains("cramfs")) {
                    findings.add(finding("Embedded flash filesystem detected", Severity.MEDIUM,
                            target.toString(), "Binwalk reported flash FS signatures.",
                            "Extract filesystem and inventory packages/binaries."));
                }
            }
        }
        if (processRunner.commandExists("trivy") && Files.isRegularFile(target)) {
            findings.addAll(runTrivyFs(target));
        }
        if (findings.isEmpty()) {
            findings.add(info("Firmware scan completed — no high-signal issues in sampled blobs", root.toString()));
        }
        return findings;
    }

    private List<FindingDraft> runTrivyFs(Path target) {
        List<FindingDraft> findings = new ArrayList<>();
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                "trivy", "fs", "--quiet", "--format", "json", target.toAbsolutePath().toString()
        ), 180);
        if (out.stdout() == null || out.stdout().isBlank()) return findings;
        try {
            JsonNode root = mapper.readTree(out.stdout());
            JsonNode results = root.path("Results");
            if (!results.isArray()) return findings;
            int n = 0;
            for (JsonNode res : results) {
                for (JsonNode v : res.path("Vulnerabilities")) {
                    if (n++ >= 80) break;
                    String id = v.path("VulnerabilityID").asText("CVE");
                    String pkg = v.path("PkgName").asText("package");
                    String sev = v.path("Severity").asText("MEDIUM").toUpperCase(Locale.ROOT);
                    Severity severity = switch (sev) {
                        case "CRITICAL" -> Severity.CRITICAL;
                        case "HIGH" -> Severity.HIGH;
                        case "LOW" -> Severity.LOW;
                        case "INFO", "UNKNOWN" -> Severity.INFO;
                        default -> Severity.MEDIUM;
                    };
                    findings.add(new FindingDraft()
                            .setTitle(id + " in firmware package " + pkg)
                            .setDescription(v.path("Description").asText("Trivy FS vulnerability in firmware contents."))
                            .setSeverity(severity)
                            .setCategory(FindingCategory.SCA)
                            .setSubCategory("FIRMWARE")
                            .setLocation(res.path("Target").asText(target.toString()) + ":" + pkg)
                            .setCveId(id.startsWith("CVE") ? id : null)
                            .setRemediation("Upgrade " + pkg + " in the firmware build (fixed: "
                                    + v.path("FixedVersion").asText("n/a") + ").")
                            .setEngineUsed("trivy-fs@firmware")
                            .setRawTool("trivy")
                            .setFingerprint("fw|trivy|" + id + "|" + pkg));
                }
            }
        } catch (Exception e) {
            if (out.stdout().contains("VulnerabilityID")) {
                findings.add(finding("Trivy reported vulnerabilities in firmware filesystem", Severity.HIGH,
                        target.toString(), "External trivy fs scan found CVE entries in firmware contents.",
                        "Upgrade embedded packages in the firmware build."));
            }
        }
        return findings;
    }

    private List<FindingDraft> scanBlob(Path path) {
        List<FindingDraft> out = new ArrayList<>();
        try {
            byte[] head = Files.readAllBytes(path);
            if (head.length > 2_000_000) {
                byte[] sample = new byte[Math.min(head.length, 512_000)];
                System.arraycopy(head, 0, sample, 0, sample.length);
                head = sample;
            }
            String ascii = new String(head, StandardCharsets.ISO_8859_1);
            if (ascii.contains("AKIA") || ascii.matches("(?s).*ghp_[A-Za-z0-9]{20,}.*")
                    || ascii.matches("(?s).*xox[baprs]-[A-Za-z0-9-]{20,}.*")) {
                out.add(finding("Secret-like string in firmware blob", Severity.CRITICAL, path.toString(),
                        "Credential pattern found in firmware binary/image.",
                        "Rotate credential; remove from firmware build artifacts."));
            }
            Matcher bb = BUSYBOX.matcher(ascii);
            if (bb.find()) {
                int major = Integer.parseInt(bb.group(1));
                int minor = Integer.parseInt(bb.group(2));
                Severity sev = (major < 1 || (major == 1 && minor < 35)) ? Severity.HIGH : Severity.MEDIUM;
                out.add(finding("BusyBox " + bb.group(0) + " embedded", sev, path.toString(),
                        "BusyBox version string present — older builds have known CVEs (e.g. CVE-2022-30065).",
                        "Upgrade BusyBox in the firmware SDK and rebuild."));
            }
            Matcher ossl = OPENSSL.matcher(ascii);
            if (ossl.find()) {
                int major = Integer.parseInt(ossl.group(1));
                int minor = Integer.parseInt(ossl.group(2));
                int patch = Integer.parseInt(ossl.group(3));
                Severity sev = Severity.LOW;
                if (major == 1 && minor == 0) sev = Severity.CRITICAL; // 1.0.x EOL
                else if (major == 1 && minor == 1 && patch < 1) sev = Severity.HIGH;
                else if (major == 1 && minor == 1) sev = Severity.MEDIUM;
                out.add(finding("OpenSSL " + ossl.group(1) + "." + ossl.group(2) + "." + ossl.group(3)
                                + ossl.group(4) + " embedded", sev, path.toString(),
                        "OpenSSL version string present — verify against known CVEs (Heartbleed-class on 1.0.x).",
                        "Pin and patch OpenSSL in the firmware toolchain."));
            }
            if (startsWith(head, new byte[]{0x27, 0x05, 0x19, 0x56}) || ascii.contains("uImage")) {
                out.add(finding("U-Boot/uImage firmware format detected", Severity.INFO, path.toString(),
                        "Firmware appears to be a U-Boot image.",
                        "Extract and analyze root filesystem packages."));
            }
            if (startsWith(head, new byte[]{0x7f, 'E', 'L', 'F'})) {
                out.add(finding("ELF binary in firmware tree", Severity.INFO, path.toString(),
                        "Native ELF binary — candidate for SCA / ROP surface review.",
                        "Inventory linked libraries; strip debug symbols from production images."));
                if (ascii.contains("system(") || ascii.contains("/bin/sh")) {
                    out.add(finding("Shell invocation strings in ELF", Severity.MEDIUM, path.toString(),
                            "Binary references shell execution helpers.",
                            "Review command construction for injection; prefer execve with argv arrays."));
                }
            }
            Matcher shadow = SHADOW_HASH.matcher(ascii);
            if (shadow.find()) {
                String algo = shadow.group(1);
                Severity sev = "1".equals(algo) || "5".equals(algo) ? Severity.HIGH : Severity.MEDIUM;
                out.add(finding("Password hash material in firmware (" + algo + ")", sev, path.toString(),
                        "Unix shadow-style password hashes embedded in image.",
                        "Remove password databases from firmware; use unique factory credentials with forced change."));
            }
            if (ascii.contains("root::") || ascii.contains("root:x:0:0") && ascii.contains("::")) {
                out.add(finding("Empty/root account markers in firmware", Severity.CRITICAL, path.toString(),
                        "Possible empty-password or world-accessible root account entry.",
                        "Ensure root has a strong hash; disable interactive root where possible."));
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private boolean isFirmwareLike(Path p) {
        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
        return n.endsWith(".bin") || n.endsWith(".img") || n.endsWith(".fw") || n.endsWith(".ubi")
                || n.endsWith(".squashfs") || n.contains("firmware") || n.endsWith(".hex")
                || n.endsWith(".elf") || n.equals("vmlinux") || n.equals("u-boot.bin");
    }

    private boolean isInterestingFs(Path p) {
        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
        return n.equals("shadow") || n.equals("passwd") || n.equals("busybox") || n.startsWith("libssl");
    }

    private boolean startsWith(byte[] data, byte[] magic) {
        if (data.length < magic.length) return false;
        for (int i = 0; i < magic.length; i++) if (data[i] != magic[i]) return false;
        return true;
    }

    private FindingDraft finding(String title, Severity sev, String loc, String desc, String rem) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory("FIRMWARE")
                .setLocation(loc)
                .setRemediation(rem)
                .setEngineUsed("builtin-firmware@0.2")
                .setRawTool("builtin-firmware")
                .setFingerprint("fw|" + title + "|" + loc);
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setEngineUsed("builtin-firmware@0.2")
                .setRawTool("builtin-firmware")
                .setFingerprint("fw|info|" + title);
    }
}
