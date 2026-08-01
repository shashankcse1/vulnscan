package com.vulnscan.iast;

/**
 * Lightweight IAST/RASP hooks callable from instrumented bytecode.
 * When {@link AgentConfig#raspBlock()} is true, critical sinks throw {@link SecurityException}.
 */
public final class RuntimeHook {
    private static volatile EventReporter reporter;
    private static volatile boolean raspBlock;

    private RuntimeHook() {}

    public static void install(EventReporter r) {
        reporter = r;
        raspBlock = r != null && r.config() != null && r.config().raspBlock();
    }

    public static void setRaspBlock(boolean block) {
        raspBlock = block;
    }

    public static void onSql(String sql) {
        EventReporter r = reporter;
        if (r == null || sql == null) return;
        String lower = sql.toLowerCase();
        if (lower.contains("' or ") || lower.contains("\" or ") || lower.contains(" union select")
                || lower.contains(" drop table") || lower.contains("--")
                || lower.contains("'; 1=1") || lower.contains("'='")) {
            reportAndMaybeBlock(r, "SQL_INJECTION", "CRITICAL", "Suspicious SQL observed at runtime",
                    "java.sql", truncate(sql, 240));
        }
    }

    public static void onHttp(String url) {
        EventReporter r = reporter;
        if (r == null || url == null) return;
        String u = url.toLowerCase();
        if (u.contains("169.254.169.254") || u.contains("metadata.google")
                || u.contains("metadata.azure.com") || u.contains("fd00:ec2::254")) {
            reportAndMaybeBlock(r, "SSRF_METADATA", "CRITICAL", "Metadata endpoint access", url,
                    "Possible SSRF to cloud metadata");
        }
        if (u.startsWith("http://") && !u.contains("localhost") && !u.contains("127.0.0.1")) {
            r.report("CLEARTEXT_HTTP", "HIGH", "Cleartext HTTP egress", url, "Outbound HTTP without TLS");
        }
    }

    public static void onCommand(String cmd) {
        EventReporter r = reporter;
        if (r == null || cmd == null) return;
        if (cmd.contains(";") || cmd.contains("`") || cmd.contains("$(") || cmd.contains("|")
                || cmd.contains("&&") || cmd.contains("\n")) {
            reportAndMaybeBlock(r, "COMMAND_INJECTION", "CRITICAL", "Suspicious process command",
                    "Runtime.exec", truncate(cmd, 200));
        }
    }

    public static void onProcessBuilder(String[] command) {
        if (command == null || command.length == 0) return;
        onCommand(String.join(" ", command));
    }

    public static void onProcessList(java.util.List<?> command) {
        if (command == null || command.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (Object o : command) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(o == null ? "" : o.toString());
        }
        onCommand(sb.toString());
    }

    public static void onLdap(String filter) {
        EventReporter r = reporter;
        if (r == null || filter == null) return;
        String f = filter.toLowerCase();
        if (f.contains(")(") || f.contains("*") && f.contains("uid=") || f.contains("\\00")) {
            reportAndMaybeBlock(r, "LDAP_INJECTION", "HIGH", "Suspicious LDAP filter",
                    "javax.naming", truncate(filter, 200));
        }
    }

    public static void onPath(String path) {
        EventReporter r = reporter;
        if (r == null || path == null) return;
        if (path.contains("../") || path.contains("..\\") || path.contains("%2e%2e")) {
            reportAndMaybeBlock(r, "PATH_TRAVERSAL", "HIGH", "Path traversal pattern",
                    "java.nio.file", truncate(path, 200));
        }
    }

    public static void onDeserialization(String className) {
        EventReporter r = reporter;
        if (r == null || className == null) return;
        String c = className.toLowerCase();
        if (c.contains("commons.collections") || c.contains("ysoserial")
                || c.contains("org.apache.commons.collections.functors")) {
            reportAndMaybeBlock(r, "UNSAFE_DESERIALIZATION", "CRITICAL",
                    "Known gadget class during deserialization", className, "Block untrusted ObjectInputStream");
        }
    }

    private static void reportAndMaybeBlock(EventReporter r, String type, String sev, String title,
                                            String loc, String evidence) {
        r.report(type, sev, title, loc, evidence);
        if (raspBlock && ("CRITICAL".equals(sev) || "HIGH".equals(sev))) {
            throw new SecurityException("VulnScan RASP blocked " + type + ": " + title);
        }
    }

    private static String truncate(String s, int n) {
        return s.length() <= n ? s : s.substring(0, n);
    }
}
