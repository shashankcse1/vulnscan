package com.vulnscan.iast;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuntimeHookTest {

    @Test
    void detectsSqlCommandAndMetadataAbuse() {
        List<String> types = new ArrayList<>();
        EventReporter reporter = new EventReporter(new AgentConfig("http://localhost", "", "t", "id", false)) {
            @Override
            public void report(String eventType, String severity, String title, String location, String evidence) {
                types.add(eventType);
            }
        };
        RuntimeHook.install(reporter);
        RuntimeHook.onSql("SELECT * FROM t WHERE id='1' OR '1'='1'");
        RuntimeHook.onCommand("ls; rm -rf /");
        RuntimeHook.onHttp("http://169.254.169.254/latest/meta-data");
        RuntimeHook.onHttp("http://evil.example/api");
        RuntimeHook.onPath("../../etc/passwd");
        RuntimeHook.onProcessList(List.of("sh", "-c", "id; whoami"));
        assertTrue(types.contains("SQL_INJECTION"));
        assertTrue(types.contains("COMMAND_INJECTION"));
        assertTrue(types.contains("SSRF_METADATA"));
        assertTrue(types.contains("CLEARTEXT_HTTP"));
        assertTrue(types.contains("PATH_TRAVERSAL"));
    }

    @Test
    void raspBlockThrowsOnCriticalSink() {
        EventReporter reporter = new EventReporter(new AgentConfig("http://localhost", "", "t", "id", true)) {
            @Override
            public void report(String eventType, String severity, String title, String location, String evidence) {
                // swallow
            }
        };
        RuntimeHook.install(reporter);
        assertThrows(SecurityException.class,
                () -> RuntimeHook.onSql("SELECT * FROM t WHERE id='1' OR '1'='1'"));
    }
}
