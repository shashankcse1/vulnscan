package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Mobile APK/IPA analysis: dangerous permissions, WebView flags, exported components,
 * secrets, cleartext, optional apktool decode.
 */
@Component
public class BuiltinMobileEngine {

    private static final Set<String> DANGEROUS_PERMS = Set.of(
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.WRITE_SETTINGS"
    );

    private final ProcessRunner processRunner;

    public BuiltinMobileEngine(ProcessRunner processRunner) {
        this.processRunner = processRunner;
    }

    public List<FindingDraft> scan(Path target) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.isRegularFile(target)) {
            findings.add(info("MOBILE target must be an APK/IPA/AAB file", String.valueOf(target)));
            return findings;
        }
        String name = target.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".apk") || name.endsWith(".aab") || name.endsWith(".zip") || name.endsWith(".ipa")) {
            findings.addAll(scanZipPackage(target));
        } else {
            findings.add(info("Unrecognized mobile package extension — scanning as zip archive", name));
            findings.addAll(scanZipPackage(target));
        }
        if (processRunner.commandExists("apktool") && name.endsWith(".apk")) {
            Path out = target.getParent().resolve(".vulnscan-apktool");
            ProcessRunner.ProcessOutcome r = processRunner.run(List.of(
                    "apktool", "d", "-f", "-o", out.toAbsolutePath().toString(), target.toAbsolutePath().toString()
            ), 180);
            if (r.success() || Files.exists(out.resolve("AndroidManifest.xml"))) {
                try {
                    String manifest = Files.readString(out.resolve("AndroidManifest.xml"));
                    findings.addAll(analyzeManifestXml(manifest, target.toString()));
                } catch (Exception ignored) {
                }
                try {
                    Path net = out.resolve("res/xml/network_security_config.xml");
                    if (Files.exists(net)) {
                        String nsc = Files.readString(net);
                        if (nsc.contains("cleartextTrafficPermitted=\"true\"")) {
                            findings.add(finding("Network security config permits cleartext", Severity.HIGH,
                                    net.toString(), "cleartextTrafficPermitted=true in network security config.",
                                    "Disable cleartext in network_security_config.xml."));
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        if (findings.isEmpty()) {
            findings.add(info("Mobile package scan completed", target.toString()));
        }
        return findings;
    }

    private List<FindingDraft> scanZipPackage(Path apk) {
        List<FindingDraft> out = new ArrayList<>();
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(apk))) {
            ZipEntry e;
            int n = 0;
            while ((e = zis.getNextEntry()) != null && n++ < 5000) {
                String en = e.getName();
                if (en.equals("AndroidManifest.xml") || en.endsWith("/AndroidManifest.xml")) {
                    byte[] axml = readLimited(zis, 400_000);
                    out.add(finding("AndroidManifest present in APK", Severity.INFO, en,
                            "Package contains AndroidManifest.xml (may be binary AXML).",
                            "Decode with apktool for exported component review."));
                    out.addAll(analyzeBinaryAxmlStrings(axml, en));
                }
                if (en.contains("Info.plist")) {
                    byte[] data = readLimited(zis, 200_000);
                    String s = new String(data, StandardCharsets.UTF_8);
                    if (s.contains("NSAllowsArbitraryLoads") && s.contains("true")) {
                        out.add(finding("iOS ATS allows arbitrary loads", Severity.HIGH, en,
                                "NSAllowsArbitraryLoads enabled — cleartext HTTP permitted.",
                                "Disable arbitrary loads; use ATS exceptions sparingly."));
                    }
                }
                if (en.endsWith(".so") || en.endsWith(".dex") || en.endsWith(".js") || en.endsWith(".json")
                        || en.endsWith(".properties") || en.endsWith(".xml") || en.endsWith(".smali")) {
                    byte[] data = readLimited(zis, 120_000);
                    String s = new String(data, StandardCharsets.ISO_8859_1);
                    if (s.contains("AKIA") || s.contains("ghp_") || s.contains("AIza")
                            || s.matches("(?s).*xox[baprs]-[A-Za-z0-9-]{20,}.*")) {
                        out.add(finding("Secret-like string in mobile package: " + en, Severity.CRITICAL, en,
                                "Credential pattern embedded in app package.",
                                "Remove secrets from the binary; use backend/token exchange."));
                    }
                    if (s.toLowerCase(Locale.ROOT).contains("android:debuggable=\"true\"")) {
                        out.add(finding("debuggable=true in package resources", Severity.HIGH, en,
                                "Application marked debuggable.",
                                "Ensure release builds set android:debuggable=false."));
                    }
                    if (s.contains("android:allowBackup=\"true\"")) {
                        out.add(finding("allowBackup=true", Severity.MEDIUM, en,
                                "Backup allowed — sensitive data may leave the device.",
                                "Set android:allowBackup=false for sensitive apps."));
                    }
                    if (s.contains("setJavaScriptEnabled(true)") || s.contains("setJavaScriptEnabled(1)")) {
                        out.add(finding("WebView JavaScript enabled", Severity.MEDIUM, en,
                                "WebView has JavaScript enabled — XSS → native bridge risk if addJavascriptInterface used.",
                                "Disable JS unless required; restrict origins; avoid addJavascriptInterface on untrusted content."));
                    }
                    if (s.contains("addJavascriptInterface")) {
                        out.add(finding("WebView addJavascriptInterface bridge", Severity.HIGH, en,
                                "Native JS bridge exposed — classic Android WebView RCE class when content is attacker-controlled.",
                                "Avoid addJavascriptInterface; if required, gate to trusted origins and API 17+ @JavascriptInterface."));
                    }
                    if (s.contains("setAllowFileAccess(true)") || s.contains("setAllowUniversalAccessFromFileURLs(true)")) {
                        out.add(finding("WebView file / universal access enabled", Severity.HIGH, en,
                                "WebView allows file or universal access — local file theft risk.",
                                "Disable file access and universal access from file URLs."));
                    }
                }
            }
        } catch (Exception ex) {
            out.add(info("APK/IPA parse incomplete", ex.getMessage()));
        }
        return out;
    }

    /**
     * Pull printable ASCII strings from binary AXML and score permissions / flags.
     */
    private List<FindingDraft> analyzeBinaryAxmlStrings(byte[] axml, String loc) {
        List<FindingDraft> out = new ArrayList<>();
        String ascii = extractAsciiStrings(axml, 4);
        Set<String> seenPerms = new LinkedHashSet<>();
        for (String perm : DANGEROUS_PERMS) {
            if (ascii.contains(perm)) seenPerms.add(perm);
        }
        if (!seenPerms.isEmpty()) {
            out.add(finding("Dangerous Android permissions (" + seenPerms.size() + ")", Severity.MEDIUM, loc,
                    "Requested: " + String.join(", ", seenPerms),
                    "Justify each dangerous permission; remove unused ones; prefer runtime request with least privilege."));
        }
        if (ascii.contains("android:debuggable") && ascii.contains("true")
                || countOccurrences(ascii, "debuggable") > 0 && ascii.contains("true")) {
            // binary may split attrs — soft signal
        }
        if (ascii.contains("usesCleartextTraffic") || ascii.contains("cleartextTrafficPermitted")) {
            out.add(finding("Cleartext traffic indicators in manifest strings", Severity.HIGH, loc,
                    "Manifest/string pool references cleartext traffic flags.",
                    "Disable cleartext; enforce HTTPS / network security config."));
        }
        if (ascii.contains("exported") && (ascii.contains("activity") || ascii.contains("receiver")
                || ascii.contains("service") || ascii.contains("provider"))) {
            out.add(finding("Exported component indicators in AXML strings", Severity.MEDIUM, loc,
                    "Manifest string pool references exported components — decode with apktool to confirm.",
                    "Minimize exported=true; require permissions on exported surfaces."));
        }
        return out;
    }

    private List<FindingDraft> analyzeManifestXml(String manifest, String loc) {
        List<FindingDraft> out = new ArrayList<>();
        if (manifest.contains("android:debuggable=\"true\"")) {
            out.add(finding("debuggable=true in AndroidManifest", Severity.HIGH, loc,
                    "Release APK should not be debuggable.", "Set android:debuggable=false."));
        }
        if (manifest.contains("android:exported=\"true\"") && manifest.contains("intent-filter")) {
            out.add(finding("Exported component with intent-filter", Severity.HIGH, loc,
                    "Exported activities/services/receivers increase attack surface.",
                    "Minimize exported=true; require permissions on exported components."));
        }
        if (manifest.contains("android:usesCleartextTraffic=\"true\"")) {
            out.add(finding("Cleartext traffic allowed", Severity.HIGH, loc,
                    "usesCleartextTraffic=true permits HTTP.",
                    "Disable cleartext; use HTTPS only."));
        }
        if (manifest.contains("android:allowBackup=\"true\"")) {
            out.add(finding("allowBackup=true in AndroidManifest", Severity.MEDIUM, loc,
                    "Application data may be backed up off-device.",
                    "Set android:allowBackup=false for sensitive apps."));
        }
        Set<String> perms = new LinkedHashSet<>();
        for (String perm : DANGEROUS_PERMS) {
            if (manifest.contains(perm)) perms.add(perm);
        }
        if (!perms.isEmpty()) {
            out.add(finding("Dangerous permissions in decoded manifest (" + perms.size() + ")", Severity.MEDIUM, loc,
                    "Requested: " + String.join(", ", perms),
                    "Remove unused dangerous permissions; document business need for remaining ones."));
        }
        int exported = countOccurrences(manifest, "android:exported=\"true\"");
        if (exported >= 3) {
            out.add(finding("Multiple exported components (" + exported + ")", Severity.MEDIUM, loc,
                    "Several components are exported — review each for intent spoofing / data leak.",
                    "Export only what other apps must invoke; add permission guards."));
        }
        return out;
    }

    private static String extractAsciiStrings(byte[] data, int minLen) {
        StringBuilder all = new StringBuilder();
        StringBuilder cur = new StringBuilder();
        for (byte b : data) {
            int c = b & 0xff;
            if (c >= 32 && c < 127) {
                cur.append((char) c);
            } else {
                if (cur.length() >= minLen) {
                    if (all.length() > 0) all.append('\n');
                    all.append(cur);
                }
                cur.setLength(0);
            }
        }
        if (cur.length() >= minLen) {
            if (all.length() > 0) all.append('\n');
            all.append(cur);
        }
        return all.toString();
    }

    private static int countOccurrences(String hay, String needle) {
        int c = 0;
        int i = 0;
        while ((i = hay.indexOf(needle, i)) >= 0) {
            c++;
            i += needle.length();
        }
        return c;
    }

    private byte[] readLimited(InputStream in, int max) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int r;
        while ((r = in.read(buf)) >= 0 && total < max) {
            int w = Math.min(r, max - total);
            bos.write(buf, 0, w);
            total += w;
        }
        return bos.toByteArray();
    }

    private FindingDraft finding(String title, Severity sev, String loc, String desc, String rem) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.SAST)
                .setSubCategory("MOBILE")
                .setLocation(loc)
                .setRemediation(rem)
                .setEngineUsed("builtin-mobile@0.2")
                .setRawTool("builtin-mobile")
                .setFingerprint("mobile|" + title + "|" + loc);
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setEngineUsed("builtin-mobile@0.2")
                .setRawTool("builtin-mobile")
                .setFingerprint("mobile|info|" + title);
    }
}
