package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import javax.net.ssl.HttpsURLConnection;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Component
public class BuiltinDastEngine {

    public List<FindingDraft> scanUrl(String target) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            URI uri = URI.create(target);
            assertSafeHost(uri.getHost());

            URL url = uri.toURL();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            // Prevent open redirect SSRF chains
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("User-Agent", "VulnScan-BuiltinDAST/0.1");

            int code = conn.getResponseCode();
            Map<String, List<String>> headers = conn.getHeaderFields();

            String location = header(headers, "Location");
            if (code >= 300 && code < 400 && location != null) {
                findings.add(finding("HTTP redirect returned (not followed)", Severity.INFO, target,
                        "Redirect Location inspected without follow for SSRF safety"));
                try {
                    URI redirect = uri.resolve(location);
                    if (redirect.getHost() != null) {
                        assertSafeHost(redirect.getHost());
                    }
                } catch (SecurityException se) {
                    findings.add(finding("Redirect target blocked by SSRF policy", Severity.HIGH, target, se.getMessage()));
                }
            }

            findings.add(new FindingDraft()
                    .setTitle("HTTP endpoint reachable")
                    .setDescription("GET " + target + " returned " + code)
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setExposure(Exposure.PUBLIC)
                    .setLocation(target)
                    .setEngineUsed("builtin-dast@0.1")
                    .setRawTool("builtin-dast"));

            if (target.startsWith("https") && !hasHeader(headers, "Strict-Transport-Security")) {
                findings.add(finding("Missing HSTS header", Severity.MEDIUM, target, "Add Strict-Transport-Security"));
            }
            if (!hasHeader(headers, "X-Content-Type-Options")) {
                findings.add(finding("Missing X-Content-Type-Options", Severity.LOW, target, "Add nosniff"));
            }
            if (!hasHeader(headers, "Content-Security-Policy")) {
                findings.add(finding("Missing Content-Security-Policy", Severity.MEDIUM, target, "Add CSP header"));
            }
            if (!hasHeader(headers, "X-Frame-Options") && !hasHeader(headers, "Content-Security-Policy")) {
                findings.add(finding("Clickjacking protection missing", Severity.MEDIUM, target,
                        "Add X-Frame-Options or CSP frame-ancestors"));
            }

            List<String> setCookie = headers.get("Set-Cookie");
            if (setCookie == null) {
                for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                    if (e.getKey() != null && e.getKey().equalsIgnoreCase("Set-Cookie")) {
                        setCookie = e.getValue();
                    }
                }
            }
            if (setCookie != null) {
                for (String cookie : setCookie) {
                    String c = cookie.toLowerCase();
                    if (!c.contains("httponly")) {
                        findings.add(finding("Cookie without HttpOnly", Severity.MEDIUM, target, "Set HttpOnly on cookies"));
                    }
                    if (target.startsWith("https") && !c.contains("secure")) {
                        findings.add(finding("Cookie without Secure flag", Severity.MEDIUM, target, "Set Secure on cookies"));
                    }
                }
            }

            if (conn instanceof HttpsURLConnection https) {
                try {
                    https.getServerCertificates();
                } catch (Exception e) {
                    findings.add(finding("TLS certificate issue", Severity.HIGH, target, e.getMessage()));
                }
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("DAST probe failed")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(target)
                    .setEngineUsed("builtin-dast@0.1")
                    .setRawTool("builtin-dast"));
        }
        return findings;
    }

    private void assertSafeHost(String host) throws Exception {
        if (host == null || host.isBlank()) {
            throw new SecurityException("URL host required");
        }
        String h = host.toLowerCase();
        if ("169.254.169.254".equals(h) || h.startsWith("169.254.") || "metadata.google.internal".equals(h)) {
            throw new SecurityException("Cloud metadata endpoints are never allowed");
        }
        InetAddress addr = InetAddress.getByName(host);
        if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress() || addr.isMulticastAddress()) {
            throw new SecurityException("Private/link-local address blocked by DAST SSRF guard: " + host);
        }
    }

    private boolean hasHeader(Map<String, List<String>> headers, String name) {
        for (String key : headers.keySet()) {
            if (key != null && key.equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }

    private String header(Map<String, List<String>> headers, String name) {
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null && !e.getValue().isEmpty()) {
                return e.getValue().get(0);
            }
        }
        return null;
    }

    private FindingDraft finding(String title, Severity severity, String location, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription("Builtin DAST/HTTP security check.")
                .setSeverity(severity)
                .setCategory(FindingCategory.DAST)
                .setExposure(Exposure.PUBLIC)
                .setLocation(location)
                .setRemediation(remediation)
                .setEngineUsed("builtin-dast@0.1")
                .setRawTool("builtin-dast")
                .setFingerprint("dast|" + title + "|" + location);
    }
}
